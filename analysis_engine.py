import datetime
import math
import re
from typing import Dict, Any

from urllib.parse import urlparse
from bs4 import BeautifulSoup
import requests
import textstat
import whois
import trafilatura


# -----------------------------
# Helper Functions
# -----------------------------

def _registrable_domain_from_host(host: str) -> str:
    if not host:
        return ""
    host = host.lower().strip('.')
    # If IPv4/IPv6 or localhost-like, return as-is
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host) or host in {"localhost"}:
        return host
    parts = host.split('.')
    if len(parts) <= 2:
        return host
    # Naive approach: last two labels
    return '.'.join(parts[-2:])


def get_domain(url: str) -> str:
    """Extract a naive registrable domain from a URL using stdlib only."""
    try:
        parsed = urlparse(url if re.match(r"^https?://", url) else f"https://{url}")
        host = parsed.hostname or ""
        return _registrable_domain_from_host(host)
    except Exception:
        return url.lower()


def _is_high_quality_domain(host: str) -> bool:
    host = (host or "").lower()
    return host.endswith("wikipedia.org") or host.endswith(".edu") or host.endswith(".gov") or host.endswith(".ac.uk") or host.endswith(".gov.uk")


# -----------------------------
# Analysis Functions
# -----------------------------

def analyze_on_page(html_content: str, text_content: str) -> Dict[str, float]:
    try:
        readability_raw = textstat.flesch_reading_ease(text_content or "")
        readability_score = max(0.0, min(100.0, float(readability_raw)))
    except Exception:
        readability_score = 0.0

    try:
        soup = BeautifulSoup(html_content or "", "html.parser")
        h1_count = len(soup.find_all("h1"))
        heading_score = 100.0 if h1_count == 1 else 20.0
    except Exception:
        heading_score = 20.0

    return {
        "readability_score": float(readability_score),
        "heading_score": float(heading_score),
    }


def analyze_outbound_links(html_content: str, domain: str) -> Dict[str, float]:
    try:
        soup = BeautifulSoup(html_content or "", "html.parser")
        links = soup.find_all("a", href=True)
        if not links:
            return {"link_quality_score": 50.0}

        external_total = 0
        high_quality_count = 0
        base_reg_domain = _registrable_domain_from_host(domain)

        for a in links:
            href = (a.get("href", "") or "").strip()
            if not href:
                continue
            if href.startswith(("#", "mailto:", "tel:", "javascript:")):
                continue

            parsed = urlparse(href if href.startswith("http") else "")
            link_host = parsed.hostname
            if not link_host:
                # relative URL -> internal
                continue
            link_reg = _registrable_domain_from_host(link_host)
            if link_reg and link_reg != base_reg_domain:
                external_total += 1
                if _is_high_quality_domain(link_reg):
                    high_quality_count += 1

        if external_total == 0:
            return {"link_quality_score": 50.0}

        pct = (high_quality_count / external_total) * 100.0
        return {"link_quality_score": float(max(0.0, min(100.0, pct)))}
    except Exception:
        return {"link_quality_score": 0.0}


def check_trust_pages(domain: str) -> Dict[str, float]:
    pages = ["/about", "/contact", "/privacy-policy"]
    found = 0

    def exists(url: str) -> bool:
        try:
            resp = requests.get(url, timeout=8)
            if 200 <= resp.status_code < 400:
                return True
        except Exception:
            return False
        return False

    base_domain = get_domain(domain)

    for p in pages:
        https_url = f"https://{base_domain}{p}"
        http_url = f"http://{base_domain}{p}"
        if exists(https_url) or exists(http_url):
            found += 1

    trust_signals_score = (found / len(pages)) * 100.0
    return {"trust_signals_score": float(trust_signals_score)}


def get_domain_age(domain: str) -> Dict[str, float]:
    try:
        base_domain = get_domain(domain)
        data = whois.whois(base_domain)
        creation_date = getattr(data, 'creation_date', None)
        if isinstance(creation_date, list):
            creation_date = next((d for d in creation_date if isinstance(d, datetime.datetime)), None)
        if not isinstance(creation_date, datetime.datetime):
            return {"domain_age_score": 0.0}
        now = datetime.datetime.utcnow()
        age_years = (now - creation_date).days / 365.25
        score = min(age_years * 10.0, 100.0)
        return {"domain_age_score": float(max(0.0, score))}
    except Exception:
        return {"domain_age_score": 0.0}


# -----------------------------
# Orchestrator
# -----------------------------

def run_full_analysis(url: str) -> Dict[str, Any]:
    domain = get_domain(url)

    html_content: str = ""
    text_content: str = ""
    try:
        downloaded = trafilatura.fetch_url(url)
        if downloaded:
            html_content = downloaded
            extracted = trafilatura.extract(downloaded, include_comments=False, include_tables=False)
            if extracted:
                text_content = extracted
    except Exception:
        pass

    onpage = analyze_on_page(html_content, text_content)
    links = analyze_outbound_links(html_content, domain)
    trust = check_trust_pages(domain)
    age = get_domain_age(domain)

    readability_score = onpage.get("readability_score", 0.0)
    heading_score = onpage.get("heading_score", 20.0)
    link_quality_score = links.get("link_quality_score", 0.0)
    trust_signals_score = trust.get("trust_signals_score", 0.0)
    domain_age_score = age.get("domain_age_score", 0.0)

    content_score = (readability_score + heading_score) / 2.0
    authority_score = (link_quality_score + trust_signals_score) / 2.0
    technical_score = domain_age_score

    overall_score = (
        content_score * 0.5 + authority_score * 0.3 + technical_score * 0.2
    )

    result: Dict[str, Any] = {
        "analyzedUrl": url,
        "domain": domain,
        "overallScore": round(float(overall_score), 2),
        "pillars": {
            "content": {
                "score": round(float(content_score), 2),
                "metrics": [
                    {"id": "readability", "label": "Readability", "value": round(float(readability_score), 2)},
                    {"id": "headings", "label": "Heading Structure", "value": round(float(heading_score), 2)},
                ],
            },
            "authority": {
                "score": round(float(authority_score), 2),
                "metrics": [
                    {"id": "link_quality", "label": "Link Quality", "value": round(float(link_quality_score), 2)},
                    {"id": "trust_signals", "label": "Trust Signals", "value": round(float(trust_signals_score), 2)},
                ],
            },
            "technical": {
                "score": round(float(technical_score), 2),
                "metrics": [
                    {"id": "domain_age", "label": "Domain Age", "value": round(float(domain_age_score), 2)},
                ],
            },
        },
    }

    return result