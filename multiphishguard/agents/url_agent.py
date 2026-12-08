"""
agents/url_agent.py — URL heuristics + domain reputation + adversarially-learned URL patterns
"""
import re, math
import tldextract
from urllib.parse import urlparse
from loguru import logger
from core.schemas import AgentResult, Verdict, PreprocessedEmail
from agents.learned_rules import get_learned_rules

URL_SHORTENERS = {"bit.ly","t.co","tinyurl.com","goo.gl","ow.ly","is.gd","buff.ly","adf.ly","shorte.st","clk.sh"}
SUSPICIOUS_TLDS = {"tk","ml","ga","cf","gq","xyz","top","click","link","online","site","website","info"}
LEGITIMATE_DOMAINS = {"google.com","microsoft.com","apple.com","amazon.com","paypal.com","facebook.com","twitter.com","linkedin.com","github.com","stackoverflow.com","wikipedia.org"}
HOMOGLYPH = re.compile(r"[0O][a-z]|[a-z][0O]|[1lI][a-z]|[a-z][1lI]")
BRAND = re.compile(r"(paypal|amazon|microsoft|apple|google|facebook|netflix|instagram|linkedin|dropbox|outlook|office365|signin|login|secure|account|verify|update)",re.I)

def _entropy(s):
    if not s: return 0.0
    p = [s.count(c)/len(s) for c in set(s)]
    return -sum(x*math.log2(x) for x in p)

class URLAgent:
    def analyze(self, email: PreprocessedEmail) -> AgentResult:
        if not email.urls:
            return AgentResult(agent="url_agent", verdict=Verdict.SAFE, score=0.05, reason="No URLs found.")
        scores = [self._score(u) for u in email.urls]
        ms, mr = max(scores, key=lambda x: x[0])
        return AgentResult(agent="url_agent", verdict=self._verdict(ms), score=round(ms,4), reason=mr,
            details={"url_count":len(email.urls),"per_url":[{"url":u[:80],"score":round(s,3),"reason":r} for u,(s,r) in zip(email.urls,scores)]})

    def _score(self, url):
        reasons, score = [], 0.0
        try:
            parsed = urlparse(url if url.startswith("http") else "http://"+url)
            ext = tldextract.extract(url)
            domain, suffix, subdomain = ext.domain.lower(), ext.suffix.lower(), ext.subdomain.lower()
            full = f"{domain}.{suffix}"; hostname = parsed.hostname or ""
        except: return 0.8, "URL parse error"

        if full in URL_SHORTENERS:        score+=0.5; reasons.append("URL shortener")
        if suffix in SUSPICIOUS_TLDS:     score+=0.3; reasons.append(f"Suspicious TLD .{suffix}")
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname): score+=0.6; reasons.append("IP as host")
        if HOMOGLYPH.search(domain):      score+=0.4; reasons.append("Homoglyph in domain")
        if BRAND.search(subdomain) and full not in LEGITIMATE_DOMAINS: score+=0.6; reasons.append(f"Brand in subdomain: {subdomain}")
        if BRAND.search(parsed.path.lower()) and full not in LEGITIMATE_DOMAINS: score+=0.3; reasons.append("Brand in path")
        if _entropy(domain) > 3.5:        score+=0.25; reasons.append(f"High entropy domain")
        if len(subdomain.split(".")) > 3: score+=0.2; reasons.append("Excessive subdomains")
        if "redirect" in url.lower() or "url=" in url.lower(): score+=0.3; reasons.append("Redirect param")
        if parsed.scheme == "http":       score+=0.1; reasons.append("HTTP not HTTPS")
        if full in LEGITIMATE_DOMAINS:    score = max(0.0, score-0.5)

        # ── ADVERSARIALLY LEARNED URL PATTERNS ───────────────────────────
        learned_pats = get_learned_rules().get("url_patterns", [])
        for pat in learned_pats:
            if pat and pat.lower() in url.lower():
                score += 0.25; reasons.append(f"learned-url:{pat}"); break
        # ─────────────────────────────────────────────────────────────────

        return min(score,1.0), "; ".join(reasons) if reasons else "No suspicious patterns"

    def _verdict(self, s):
        if s>=0.70: return Verdict.PHISHING
        if s<=0.35: return Verdict.SAFE
        return Verdict.UNCERTAIN
