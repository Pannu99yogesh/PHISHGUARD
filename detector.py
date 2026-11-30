
import ipaddress
import joblib
import numpy as np

from pathlib import Path
from urllib.parse import urlparse


MODEL_PATH = Path(__file__).parent / "models" / "phishing_model.joblib"


def extract_features(url):
    url = str(url).strip()

    parsed = urlparse(
        url if "://" in url else "http://" + url
    )

    hostname = (parsed.hostname or "").lower()

    # Treat www.example.com and example.com consistently
    normalized_hostname = hostname

    if normalized_hostname.startswith("www."):
        normalized_hostname = normalized_hostname[4:]

    # Normalize trailing slashes
    path = (parsed.path or "").rstrip("/")

    # Root path "/" and empty path should both have length 0
    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    suspicious_words = [
        "login", "verify", "account", "update",
        "secure", "banking", "password", "signin",
        "confirm", "wallet"
    ]

    # Canonical URL length: ignore www and trailing slash differences
    try:
        port = parsed.port
    except ValueError:
        port = None

    canonical_url = (
        parsed.scheme.lower()
        + "://"
        + normalized_hostname
        + (f":{port}" if port else "")
        + path
    )

    if parsed.query:
        canonical_url += "?" + parsed.query

    return {
        "url_length": len(canonical_url),
        "hostname_length": len(normalized_hostname),
        "path_length": len(path),
        "dot_count": normalized_hostname.count("."),
        "hyphen_count": url.count("-"),
        "at_count": url.count("@"),
        "question_count": url.count("?"),
        "equal_count": url.count("="),
        "digit_count": sum(c.isdigit() for c in url),
        "https": int(parsed.scheme.lower() == "https"),
        "has_ip": has_ip,
        "suspicious_words": sum(
            word in url.lower() for word in suspicious_words
        ),
        "double_slash": int("//" in path),
        "subdomain_count": max(
            0, len(normalized_hostname.split(".")) - 2
        )
    }


FEATURE_NAMES = list(
    extract_features("https://example.com").keys()
)


def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained model not found. Run: python train_model.py"
        )

    return joblib.load(MODEL_PATH)


def analyze_url(url):
    features = extract_features(url)
    model = load_model()

    values = np.array(
        [[features[name] for name in FEATURE_NAMES]]
    )

    prediction = int(model.predict(values)[0])

    probabilities = model.predict_proba(values)[0]

    phishing_index = list(model.classes_).index(1)

    probability = float(probabilities[phishing_index])

    reasons = []

    if features["has_ip"]:
        reasons.append(
            "URL uses an IP address instead of a domain"
        )

    if features["at_count"]:
        reasons.append("URL contains an @ symbol")

    if features["suspicious_words"]:
        reasons.append(
            "Contains suspicious keyword patterns"
        )

    if not features["https"]:
        reasons.append("URL does not use HTTPS")

    if features["url_length"] > 75:
        reasons.append("Unusually long URL")

    if features["hyphen_count"] > 3:
        reasons.append("Contains multiple hyphens")

    if features["subdomain_count"] > 2:
        reasons.append("Contains multiple subdomains")

    if not reasons:
        reasons.append(
            "No obvious suspicious URL patterns detected"
        )

    return {
        "prediction": (
            "Phishing" if prediction == 1 else "Legitimate"
        ),
        "risk_score": round(probability * 100, 2),
        "features": features,
        "reasons": reasons
    }

