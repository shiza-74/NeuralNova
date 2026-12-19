"""MOD-05 Phishing Detection: PhishTank lookup first, local NLP model as fallback (FR007).

Flow (SDD 3.5):
1. The URL is checked for a valid format (urllib.parse). Invalid -> PhishingError("INVALID_URL").
2. If a PhishTank key is configured, PhishTank is asked. A known phishing URL is answered from there
   (source "PhishTank"). Timeout, error or "not in database" -> step 3.
3. Official domains of well-known services (TRUSTED_DOMAINS) are Safe (source "Allowlist").
4. The local NLP model (TF-IDF of character and word n-grams of the URL, Logistic Regression)
   gives a phishing probability (source "NLP_Fallback").

The same url_text() and lexical_features() functions are used for training
(scripts/train_phishing.py) and for prediction here, so both always see identical inputs.
"""
from __future__ import annotations

import ipaddress
import math
import re
import threading
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np

import config

MODEL_PATH = Path(config.MODELS_DIR) / "phishing_model.joblib"
MAX_URL_LENGTH = 2048
# a domain name: labels separated by dots, the last one (TLD) starting with a letter
HOST_PATTERN = re.compile(r"[a-z0-9\-_.\u00a1-\uffff]+\.[a-z\u00a1-\uffff][a-z0-9\-\u00a1-\uffff]*")
CHAR_NGRAMS, CHAR_HASH = (1, 6), 2 ** 20    # character n-grams and their hashing space
WORD_NGRAMS, WORD_HASH = (1, 2), 2 ** 19    # word (token) n-grams
PHISHTANK_URL = "https://checkurl.phishtank.com/checkurl/"

# Words that phishing pages put in their address to look official (SDD 3.5: "suspicious keywords")
SUSPICIOUS_WORDS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "account", "update",
    "confirm", "banking", "bank", "password", "passwd", "wallet", "webscr", "ebayisapi", "support",
    "billing", "unlock", "suspend", "recover", "authenticate", "auth", "validate", "invoice", "payment",
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "netflix", "amazon", "metamask",
)
FREE_HOSTING = (
    "000webhostapp.com", "firebaseapp.com", "web.app", "weebly.com", "wixsite.com", "godaddysites.com",
    "blogspot.com", "github.io", "glitch.me", "netlify.app", "vercel.app", "ipfs.io", "pages.dev",
    "herokuapp.com", "duckdns.org", "ngrok.io", "r2.dev", "workers.dev", "sites.google.com",
)
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy")
# Official domains of well-known services. URL models learn that words like "outlook", "paypal" or
# "login" are suspicious, so the real sites would be flagged; their own domains are trusted instead
# (a domain-reputation allowlist, like browsers use). Look-alikes such as paypal.com.verify.xyz are NOT
# matched: the registered domain there is verify.xyz.
TRUSTED_DOMAINS = {
    "google.com", "google.com.pk", "youtube.com", "gmail.com", "microsoft.com", "office.com", "live.com",
    "outlook.com", "microsoftonline.com", "bing.com", "apple.com", "icloud.com", "amazon.com", "paypal.com",
    "facebook.com", "instagram.com", "whatsapp.com", "twitter.com", "x.com", "linkedin.com", "github.com",
    "wikipedia.org", "netflix.com", "yahoo.com", "stackoverflow.com", "zoom.us", "adobe.com", "dropbox.com",
    "virustotal.com", "cloudflare.com", "mozilla.org", "python.org", "kaggle.com",
    # Pakistan: university, government, banks and wallets
    "iub.edu.pk", "hec.gov.pk", "nadra.gov.pk", "fbr.gov.pk", "sbp.org.pk", "pta.gov.pk", "hbl.com",
    "meezanbank.com", "ubldigital.com", "bankalfalah.com", "mcb.com.pk", "jazzcash.com.pk",
    "easypaisa.com.pk", "daraz.pk",
}
# Parts of trusted domains where anybody can publish pages (often abused by phishing): never trusted
USER_CONTENT_HOSTS = (
    "sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "storage.googleapis.com",
    "firebasestorage.googleapis.com", "onedrive.live.com", "1drv.ms", "forms.office.com", "sway.office.com",
    "sharepoint.com", "dl.dropboxusercontent.com", "gist.github.com", "raw.githubusercontent.com",
)
# second-level labels that belong to the suffix (example.co.uk -> registered domain example.co.uk)
SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go", "gob", "nic", "mil"}

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "dots_in_host", "subdomains",
    "hyphens_in_host", "digits_in_host", "digit_ratio", "special_ratio", "host_is_ip", "has_at",
    "has_port", "double_slash_in_path", "query_params", "path_depth", "host_entropy", "url_entropy",
    "suspicious_words", "free_hosting", "shortener", "punycode", "longest_token", "tld_length",
]


class PhishingError(Exception):
    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


@dataclass
class ParsedUrl:
    original: str
    host: str              # lower case, no "www.", no port
    path: str
    query: str
    port: int | None
    text: str              # normalised text the model reads


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def parse_url(url: str) -> ParsedUrl:
    """Validate a URL and split it. Raises PhishingError("INVALID_URL") for bad input."""
    if not isinstance(url, str):
        raise PhishingError("URL must be text.", "INVALID_URL")
    raw = url.strip()
    if not raw or len(raw) > MAX_URL_LENGTH or any(ch.isspace() for ch in raw):
        raise PhishingError("Invalid URL: empty, too long or contains spaces.", "INVALID_URL")
    candidate = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(candidate)
        port = parts.port
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError as exc:
        raise PhishingError(f"Invalid URL: {exc}", "INVALID_URL") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise PhishingError("Only http:// and https:// URLs can be checked.", "INVALID_URL")
    if not host or not (_is_ip(host) or HOST_PATTERN.fullmatch(host)):
        raise PhishingError("Invalid URL: the address has no valid domain name.", "INVALID_URL")
    if host.startswith("www."):
        host = host[4:]
    return ParsedUrl(original=raw, host=host, path=parts.path, query=parts.query, port=port,
                     text=url_text(host, parts.path, parts.query))


def url_text(host: str, path: str, query: str) -> str:
    """Normalised form the model reads: no scheme, no "www.", lower case, no trailing slash.

    Scheme and "www." are removed on purpose: in the training data they say more about how the
    lists were collected than about phishing, and today most phishing sites also use https.
    """
    text = host + path.rstrip("/")
    if query:
        text += "?" + query
    return text.lower()


def registered_domain(host: str) -> str:
    """Approximate registered domain (example.co.uk, example.com). Used to keep train/test apart."""
    if _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_trusted(p: ParsedUrl) -> bool:
    if _is_ip(p.host) or any(p.host == h or p.host.endswith("." + h) for h in USER_CONTENT_HOSTS):
        return False
    return registered_domain(p.host) in TRUSTED_DOMAINS


def lexical_features(p: ParsedUrl) -> list[float]:
    """Hand-made features named in SDD 3.5 (length, TLD, subdomains, keywords, entropy, ...)."""
    url = p.text
    host = p.host
    ip = _is_ip(host)
    labels = host.split(".")
    reg = registered_domain(host)
    subdomains = 0 if ip else max(0, len(labels) - len(reg.split(".")))
    digits = sum(ch.isdigit() for ch in url)
    special = sum(not ch.isalnum() for ch in url)
    tokens = re.split(r"[^a-z0-9]+", url)
    words = sum(url.count(w) for w in SUSPICIOUS_WORDS)
    return [
        len(url), len(host), len(p.path), len(p.query), host.count("."), subdomains,
        host.count("-"), sum(ch.isdigit() for ch in host), digits / max(len(url), 1),
        special / max(len(url), 1), float(ip), float("@" in url), float(p.port is not None),
        float("//" in p.path), (p.query.count("&") + 1) if p.query else 0, p.path.count("/"),
        _entropy(host), _entropy(url), words,
        float(any(host == d or host.endswith("." + d) for d in FREE_HOSTING)),
        float(host in SHORTENERS), float("xn--" in host), max((len(t) for t in tokens), default=0),
        0 if ip else len(labels[-1]),
    ]


def make_vectorizers():
    """Character 1-6 grams and word 1-2 grams of the normalised URL (the "NLP" part, SDD 3.5).

    Hashing vectorizers store no vocabulary, so the saved model stays small; the fitted
    TF-IDF weights are saved with the model.
    """
    from sklearn.feature_extraction.text import HashingVectorizer
    chars = HashingVectorizer(analyzer="char", ngram_range=CHAR_NGRAMS, n_features=CHAR_HASH,
                              alternate_sign=False, norm=None, lowercase=False, dtype=np.float32)
    words = HashingVectorizer(analyzer="word", token_pattern=r"[a-z0-9]+", ngram_range=WORD_NGRAMS,
                              n_features=WORD_HASH, alternate_sign=False, norm=None, lowercase=False,
                              dtype=np.float32)
    return chars, words


def ngram_counts(texts: list[str]):
    from scipy.sparse import hstack
    chars, words = make_vectorizers()
    return hstack([chars.transform(texts), words.transform(texts)], format="csr")


def build_matrix(parsed: list[ParsedUrl], tfidf, lexical_scaler=None):
    """Model input: TF-IDF n-grams, plus the scaled lexical features when the model uses them."""
    from scipy.sparse import csr_matrix, hstack
    grams = tfidf.transform(ngram_counts([p.text for p in parsed]))
    if lexical_scaler is None:
        return grams
    lex = lexical_scaler.transform(np.asarray([lexical_features(p) for p in parsed], dtype=np.float64))
    return hstack([grams, csr_matrix(np.clip(lex, -5, 5))], format="csr")


class PhishingModel:
    """Loads models/phishing_model.joblib ({"tfidf", "lexical_scaler", "classifier", "threshold", "meta"})."""

    def __init__(self, path: Path = MODEL_PATH):
        import joblib
        if not Path(path).exists():
            raise PhishingError("Phishing model file is missing (run scripts/train_phishing.py).", "MODEL_MISSING")
        bundle = joblib.load(path)
        self.tfidf = bundle["tfidf"]
        self.lexical_scaler = bundle.get("lexical_scaler")
        self.classifier = bundle["classifier"]
        self.threshold = float(bundle.get("threshold", 0.5))
        self.meta = bundle.get("meta", {})

    def probability(self, urls: list[str]) -> np.ndarray:
        parsed = [parse_url(u) for u in urls]
        x = build_matrix(parsed, self.tfidf, self.lexical_scaler)
        return self.classifier.predict_proba(x)[:, 1]


@dataclass
class UrlVerdict:
    url: str
    verdict: str               # "Phishing" | "Safe"
    confidence: float          # 0..1, confidence in the verdict
    phishing_probability: float
    source: str                # "PhishTank" | "Allowlist" | "NLP_Fallback"
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"url": self.url, "verdict": self.verdict, "confidence": round(self.confidence, 4),
                "phishing_probability": round(self.phishing_probability, 4), "source": self.source,
                "details": self.details}


class PhishTankClient:
    """PhishTank checkurl API (v2). Returns True/False when it knows the URL, None otherwise."""

    def __init__(self, app_key: str, session=None, timeout: float = 5.0):
        import requests
        self.app_key = app_key
        self.session = session or requests.Session()
        self.timeout = timeout

    def lookup(self, url: str) -> bool | None:
        try:
            response = self.session.post(PHISHTANK_URL, data={"url": url, "format": "json", "app_key": self.app_key},
                                         headers={"User-Agent": "phishtank/NeuralNova"}, timeout=self.timeout)
            if response.status_code != 200:
                return None
            results = response.json().get("results", {})
        except Exception:  # noqa: BLE001  timeout, network or bad JSON -> use the NLP model (SDD 3.5)
            return None
        if not results.get("in_database"):
            return None
        return bool(results.get("valid")) and bool(results.get("verified", True))


class PhishingDetector:
    def __init__(self, model: PhishingModel | None = None, phishtank: PhishTankClient | None = None):
        self._model = model
        self._lock = threading.Lock()
        self.phishtank = phishtank
        if self.phishtank is None and config.PHISHTANK_API_KEY:
            self.phishtank = PhishTankClient(config.PHISHTANK_API_KEY)

    @property
    def model(self) -> PhishingModel:
        with self._lock:                       # loaded once, on the first URL check
            if self._model is None:
                self._model = PhishingModel()
        return self._model

    def check(self, url: str) -> UrlVerdict:
        parsed = parse_url(url)
        if self.phishtank is not None:
            known = self.phishtank.lookup(parsed.original if "://" in parsed.original else "http://" + parsed.original)
            if known:
                return UrlVerdict(parsed.original, "Phishing", 1.0, 1.0, "PhishTank",
                                  {"note": "Listed as a verified phishing site in PhishTank"})
        if is_trusted(parsed):
            return UrlVerdict(parsed.original, "Safe", 1.0, 0.0, "Allowlist",
                              {"domain": parsed.host, "note": "Official domain of a well-known service"})
        probability = float(self.model.probability([parsed.original])[0])
        phishing = probability >= self.model.threshold
        reasons = explain(parsed)
        return UrlVerdict(parsed.original, "Phishing" if phishing else "Safe",
                          probability if phishing else 1.0 - probability, probability, "NLP_Fallback",
                          {"domain": parsed.host, "signals": reasons})


def explain(p: ParsedUrl) -> list[str]:
    """Short human-readable reasons shown in the dashboard (not used by the model)."""
    reasons = []
    if _is_ip(p.host):
        reasons.append("The address uses an IP number instead of a domain name")
    found = [w for w in SUSPICIOUS_WORDS if w in p.text]
    if found:
        reasons.append("Contains words often used in phishing: " + ", ".join(found[:5]))
    if "@" in p.text:
        reasons.append("Contains '@', which can hide the real address")
    if any(p.host == d or p.host.endswith("." + d) for d in FREE_HOSTING):
        reasons.append("Hosted on a free website service")
    if p.host in SHORTENERS:
        reasons.append("Short link: the real destination is hidden")
    if "xn--" in p.host:
        reasons.append("Uses special characters that can imitate another domain (punycode)")
    reg = registered_domain(p.host)
    if not _is_ip(p.host) and len(p.host.split(".")) - len(reg.split(".")) >= 3:
        reasons.append("Has many sub-domains")
    if len(p.text) > 100:
        reasons.append("Very long address")
    return reasons

