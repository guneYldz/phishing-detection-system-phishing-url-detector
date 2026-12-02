"""
Phishing URL Tespit Sistemi - FastAPI Servisi
XGBoost modelini belleğe yükler, tekil ve toplu URL analizi uç noktaları ile web arayüzünü sunar.
"""

import os
import re
import sys
import json
import time
from urllib.parse import urlparse
from typing import List, Dict, Any, Tuple

import joblib
import pandas as pd
import xgboost as xgb
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from features.extract_features import (
    SECOND_LEVEL_CCTLD,
    calculate_entropy,
    extract_hostname,
    extract_url_features,
    has_suspicious_tld,
    is_abused_hosting,
    normalize_url,
    split_domain_parts,
)

API_VERSION = "0.7.0"
MAX_BATCH_URLS = 100
MAX_URL_LENGTH = 4096
ACTIVE_ENDPOINTS = [
    "/",
    "/ui",
    "/api",
    "/api/health",
    "/api/model-info",
    "/api/analyze",
    "/api/batch-analyze",
]

app = FastAPI(
    title="PhishGuard AI - Kimlik Avı URL Tespit Sistemi",
    description="XGBoost ve leksikal özellik çıkarımı tabanlı URL analiz servisi",
    version=API_VERSION,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Tüm yanıtlara temel HTTP güvenlik başlıklarını ekler."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    if request.url.path in {"/", "/ui", "/ui/"}:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self' http://127.0.0.1:8000 http://localhost:8000; "
            "frame-ancestors 'none'"
        )
    return response

MODELS_DIR = os.path.join(PROJECT_ROOT, "models")
XGB_JOBLIB_PATH = os.path.join(MODELS_DIR, "xgboost_model.joblib")
XGB_JSON_PATH = os.path.join(MODELS_DIR, "xgboost_model.json")
FEATURE_NAMES_PATH = os.path.join(MODELS_DIR, "feature_names.joblib")
EVAL_RESULTS_PATH = os.path.join(MODELS_DIR, "model_evaluation_results.json")
FRONTEND_DIR = os.path.join(PROJECT_ROOT, "frontend")
FRONTEND_HTML_PATH = os.path.join(FRONTEND_DIR, "index.html")

if os.path.isdir(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")

MODEL = None
FEATURE_NAMES: List[str] = []
MODEL_METRICS: Dict[str, Any] = {}


def load_artifacts() -> None:
    """Eğitilmiş XGBoost modelini, özellik listesini ve test metriklerini yükler."""
    global MODEL, FEATURE_NAMES, MODEL_METRICS

    if os.path.exists(FEATURE_NAMES_PATH):
        FEATURE_NAMES = joblib.load(FEATURE_NAMES_PATH)
    else:
        sample_feats = extract_url_features("https://www.google.com")
        FEATURE_NAMES = list(sample_feats.keys())

    if os.path.exists(XGB_JOBLIB_PATH):
        MODEL = joblib.load(XGB_JOBLIB_PATH)
    elif os.path.exists(XGB_JSON_PATH):
        clf = xgb.XGBClassifier()
        clf.load_model(XGB_JSON_PATH)
        MODEL = clf
    else:
        raise FileNotFoundError(f"Eğitilmiş model dosyası bulunamadı: {XGB_JOBLIB_PATH}")

    if os.path.exists(EVAL_RESULTS_PATH):
        with open(EVAL_RESULTS_PATH, "r", encoding="utf-8") as f:
            MODEL_METRICS = json.load(f)


def read_frontend_html() -> str:
    """Web arayüzü HTML dosyasını okur."""
    if not os.path.exists(FRONTEND_HTML_PATH):
        raise HTTPException(status_code=404, detail="Web arayüzü dosyası bulunamadı.")

    with open(FRONTEND_HTML_PATH, "r", encoding="utf-8") as f:
        return f.read()


load_artifacts()


class URLAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=4096, description="Analiz edilecek URL")


class BatchURLAnalyzeRequest(BaseModel):
    urls: List[str] = Field(..., description="Toplu analiz edilecek URL listesi (en fazla 100)")


def generate_lexical_risk_factors(features: dict, phishing_prob: float) -> List[Dict[str, str]]:
    """Çıkarılan leksikal özelliklere göre okunabilir risk açıklamaları üretir."""
    findings = []

    if features.get("has_ip") == 1:
        findings.append({
            "severity": "high",
            "factor": "IP Adresi Kullanımı",
            "description": "Domain adı yerine doğrudan IPv4 adresi kullanılmış."
        })

    if features.get("brand_spoofing") == 1:
        findings.append({
            "severity": "high",
            "factor": "Marka Taklidi (Brand Spoofing)",
            "description": "URL içerisinde popüler bir marka adı geçiyor ancak ana domain bu markaya ait değil."
        })

    if features.get("tld_in_path_or_sub") == 1:
        findings.append({
            "severity": "high",
            "factor": "Subdomain veya Path İçinde Yanıltıcı TLD",
            "description": "Alt alan adı veya dizin yolunda yanıltıcı uzantı (.com, .net vb.) tespit edildi."
        })

    if features.get("num_at", 0) > 0:
        findings.append({
            "severity": "high",
            "factor": "'@' Sembolü Kullanımı",
            "description": "URL içinde kullanıcıyı farklı bir adrese yönlendirebilecek '@' karakteri mevcut."
        })

    if features.get("is_https") == 0:
        findings.append({
            "severity": "medium",
            "factor": "HTTPS Eksikliği",
            "description": "Bağlantı güvenli HTTPS şeması kullanmıyor."
        })

    if features.get("has_action_keywords") == 1:
        findings.append({
            "severity": "medium",
            "factor": "Şüpheli Eylem Anahtar Kelimeleri",
            "description": "URL içinde 'login, verify, secure, account, update' gibi hassas anahtar kelimeler yer alıyor."
        })

    if features.get("prefix_suffix") == 1:
        findings.append({
            "severity": "medium",
            "factor": "Domain İçinde Tire (-) Kullanımı",
            "description": "Alan adında kimlik avı sitelerinde sıkça görülen tire (-) kullanımı tespit edildi."
        })

    if features.get("is_shortened") == 1:
        findings.append({
            "severity": "medium",
            "factor": "URL Kısaltma Servisi",
            "description": "Hedef adresi gizleyen bir URL kısaltma servisi kullanılmış."
        })

    if features.get("url_length", 0) > 75:
        findings.append({
            "severity": "medium",
            "factor": f"Uzun URL Yapısı ({features['url_length']} karakter)",
            "description": "URL uzunluğu standart güvenli sitelerin ortalamasının üzerinde."
        })

    if features.get("shannon_entropy", 0.0) >= 4.6:
        findings.append({
            "severity": "low",
            "factor": f"Yüksek Karakter Entropisi ({features['shannon_entropy']})",
            "description": "URL diziliminde rastgele karakter/rakam karmaşıklığı yüksek."
        })

    if not findings and phishing_prob < 0.5:
        findings.append({
            "severity": "safe",
            "factor": "Standart Leksikal Yapı",
            "description": "URL uzunluğu ve karakter dağılımı meşru sitelerle uyumlu."
        })

    return findings


TRUSTED_ROOTS = {
    "google.com", "google.com.tr", "youtube.com", "gmail.com",
    "github.com", "gitlab.com", "bitbucket.org",
    "microsoft.com", "live.com", "office.com", "apple.com", "icloud.com",
    "amazon.com", "amazon.co.uk", "amazon.com.tr",
    "wikipedia.org", "wikimedia.org", "python.org", "pypi.org",
    "mozilla.org", "stackoverflow.com", "stackexchange.com",
    "openai.com", "anthropic.com", "huggingface.co",
    "cloudflare.com", "medium.com", "reddit.com", "linkedin.com",
    "twitter.com", "x.com", "instagram.com", "facebook.com", "whatsapp.com",
    "netflix.com", "spotify.com", "paypal.com", "stripe.com",
    "zoom.us", "slack.com", "notion.so", "figma.com", "canva.com", "adobe.com",
    "oracle.com", "ibm.com", "nvidia.com", "amd.com", "intel.com",
    "apache.org", "gnu.org", "linux.org", "kernel.org", "debian.org", "ubuntu.com",
    "docker.com", "kubernetes.io", "npmjs.com", "rust-lang.org", "golang.org", "go.dev",
    "w3.org", "w3schools.com", "bbc.co.uk", "bbc.com", "nytimes.com", "reuters.com",
}
TRUSTED_ACADEMIC_GOV_SUFFIXES = (
    ".edu", ".edu.tr", ".gov", ".gov.tr", ".ac.uk", ".k12.tr", ".bel.tr", ".mil",
)
SUSPICIOUS_PATH_EXT_RE = re.compile(
    r"\.(?:php|asp|aspx|jsp|cgi|exe|apk|scr|bat|vbs|ps1|zip|rar|iso|dmg|msi)(?:$|[/?#])",
    re.IGNORECASE,
)
LONG_DIGIT_SEQ_RE = re.compile(r"\d{6,}")
MIXED_LONG_TOKEN_RE = re.compile(r"(?=[a-z0-9]{14,})(?=.*\d.*\d)[a-z0-9]+", re.IGNORECASE)
SCHEME_PREFIX_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
HOST_PORT_ONLY_RE = re.compile(r"^[^/:?#]+:\d+(?:[/?#]|$)")
IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def validate_url_input(raw_url: str) -> str:
    """
    Kullanıcı URL girdisini doğrular; boş, geçersiz şemalı, boşluk içeren veya
    geçersiz host yapısına sahip girdiler için açıklayıcı ValueError fırlatır.
    """
    url_clean = raw_url.strip()
    if not url_clean:
        raise ValueError("URL adresi boş olamaz.")
    if len(url_clean) < 4 or len(url_clean) > MAX_URL_LENGTH:
        raise ValueError("Geçerli bir URL uzunluğu girin (4-4096 karakter, örn: google.com).")
    if any(ch.isspace() or ord(ch) < 32 for ch in url_clean):
        raise ValueError("URL adresi boşluk veya kontrol karakteri içeremez.")

    if "://" in url_clean:
        scheme = url_clean.split("://", 1)[0].lower()
        if scheme not in {"http", "https"}:
            raise ValueError("Yalnızca HTTP ve HTTPS protokolleri desteklenmektedir.")
    elif SCHEME_PREFIX_RE.match(url_clean) and not HOST_PORT_ONLY_RE.match(url_clean):
        raise ValueError("Geçersiz veya desteklenmeyen URL şeması. Lütfen http:// veya https:// kullanın.")

    parsed = urlparse(normalize_url(url_clean))
    netloc = parsed.netloc
    if not netloc:
        raise ValueError("URL içinde geçerli bir alan adı (host) bulunamadı.")

    host_port = netloc.rsplit("@", 1)[-1]
    if ":" in host_port:
        hostname, port_str = host_port.split(":", 1)
        if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
            raise ValueError("URL içinde geçersiz port numarası belirtilmiş.")
    else:
        hostname = host_port

    hostname = hostname.lower().rstrip(".")
    if not hostname or ".." in hostname:
        raise ValueError("URL içinde geçerli bir alan adı (host) bulunamadı.")

    ipv4_match = IPV4_RE.match(hostname)
    if ipv4_match:
        if any(int(octet) > 255 for octet in ipv4_match.groups()):
            raise ValueError("URL içindeki IPv4 adresi geçersiz (0-255 aralığında olmalıdır).")
        return url_clean

    labels = hostname.split(".")
    if len(labels) < 2 or any(not lbl or lbl.startswith("-") or lbl.endswith("-") for lbl in labels):
        raise ValueError("Geçersiz alan adı formatı (örn: example.com veya https://example.com).")

    tld = labels[-1]
    if len(tld) < 2 or not any(ch.isalpha() for ch in tld):
        raise ValueError("Geçersiz üst düzey alan adı (TLD) uzantısı.")

    for lbl in labels:
        if not all(ch.isalnum() or ch == "-" for ch in lbl):
            raise ValueError("Alan adı geçersiz karakter içeriyor.")

    return url_clean


def extract_features_for_model(url_clean: str) -> Tuple[str, Dict[str, Any], Dict[str, Any], bool]:
    """
    Görünüm için ham URL özelliklerini, model tahmini için ise Tranco eğitim formatıyla
    (https://domain/) uyumlu normalize edilmiş özellikleri döndürür.
    Bilinmeyen alan adlarında path/subdomain/http sinyallerini koruyarak yanlış negatifleri önler.
    """
    normalized_url = normalize_url(url_clean)
    raw_features = extract_url_features(normalized_url)

    parsed = urlparse(normalized_url)
    hostname = extract_hostname(parsed.netloc)
    path = parsed.path
    query = parsed.query
    path_and_query = f"{path}?{query}" if query else path

    _, subdomain_str, num_subdomains = split_domain_parts(hostname, has_ip=raw_features.get("has_ip", 0))
    domain_parts = [p for p in hostname.split(".") if p]
    if len(domain_parts) >= 3 and len(domain_parts[-1]) == 2 and domain_parts[-2] in SECOND_LEVEL_CCTLD:
        registrable_host = ".".join(domain_parts[-3:])
    elif len(domain_parts) >= 2:
        registrable_host = ".".join(domain_parts[-2:])
    else:
        registrable_host = hostname

    is_trusted_root = (
        registrable_host in TRUSTED_ROOTS
        or registrable_host.endswith(TRUSTED_ACADEMIC_GOV_SUFFIXES)
    )

    suspicious_path_query = any(
        [
            bool(SUSPICIOUS_PATH_EXT_RE.search(path)),
            bool(LONG_DIGIT_SEQ_RE.search(path_and_query)),
            bool(MIXED_LONG_TOKEN_RE.search(path_and_query)),
            raw_features.get("num_percent", 0) > 3,
            raw_features.get("query_length", 0) > 80,
            raw_features.get("num_ampersand", 0) >= 3,
            calculate_entropy(path_and_query) >= 4.7,
        ]
    )

    has_hard_red_flags = any(
        [
            raw_features.get("has_ip") == 1,
            raw_features.get("brand_spoofing") == 1,
            raw_features.get("tld_in_path_or_sub") == 1,
            raw_features.get("has_double_slash_path") == 1,
            raw_features.get("is_shortened") == 1,
            raw_features.get("num_at", 0) > 0,
            raw_features.get("prefix_suffix") == 1,
            raw_features.get("url_length", 0) > 140,
            is_abused_hosting(hostname),
            has_suspicious_tld(hostname),
            any(ch.isdigit() for ch in hostname),
            calculate_entropy(hostname) >= 4.1,
            num_subdomains > 1,
            suspicious_path_query,
            "_" in hostname,
        ]
    )
    if has_hard_red_flags:
        return normalized_url, raw_features, raw_features, False

    if is_trusted_root:
        model_features = extract_url_features(f"https://{registrable_host}/")
        is_clean_explicit_http = raw_features.get("is_https") == 0
        return normalized_url, raw_features, model_features, is_clean_explicit_http

    # Bilinmeyen alan adlarında: yalnızca HTTPS/şemasız kök alan adı (veya www. + kök alan adı)
    # Tranco eğitim formatıyla hizalanır; path/query, non-www subdomain veya explicit http:// ham bırakılır.
    is_root_only = (
        raw_features.get("is_https") == 1
        and raw_features.get("has_action_keywords") == 0
        and path in {"", "/"}
        and not query
        and subdomain_str in {"", "www"}
    )
    if is_root_only:
        model_features = extract_url_features(f"https://{registrable_host}/")
        return normalized_url, raw_features, model_features, False

    return normalized_url, raw_features, raw_features, False


def adjust_probabilities(
    benign_prob: float,
    phishing_prob: float,
    is_clean_explicit_http: bool,
) -> Tuple[float, float]:
    """Açıkça http:// yazılmış temiz domainlerde yalnızca şema kaynaklı yanlış pozitifi dengeler."""
    if is_clean_explicit_http:
        adjusted_phish = max(phishing_prob, 0.28)
        return max(0.0, 1.0 - adjusted_phish), adjusted_phish
    return benign_prob, phishing_prob


def determine_risk_level(phishing_prob: float) -> str:
    if phishing_prob >= 0.85:
        return "KRİTİK"
    elif phishing_prob >= 0.50:
        return "YÜKSEK"
    elif phishing_prob >= 0.25:
        return "ORTA"
    return "DÜŞÜK (GÜVENLİ)"


def build_analysis_result(
    url_clean: str,
    normalized_url: str,
    features: Dict[str, Any],
    benign_prob: float,
    phishing_prob: float,
    latency_ms: float,
) -> Dict[str, Any]:
    """Tekil ve toplu URL analizleri için ortak sonuç sözlüğünü oluşturur."""
    pred_label = int(1 if phishing_prob >= 0.50 else 0)
    risk_factors = generate_lexical_risk_factors(features, phishing_prob)

    return {
        "url": url_clean,
        "normalized_url": normalized_url,
        "prediction": pred_label,
        "label": "PHISHING" if pred_label == 1 else "BENIGN",
        "is_phishing": bool(pred_label == 1),
        "phishing_probability": round(phishing_prob, 4),
        "benign_probability": round(benign_prob, 4),
        "risk_level": determine_risk_level(phishing_prob),
        "latency_ms": round(latency_ms, 3),
        "meets_latency_sla": bool(latency_ms < 100.0),
        "risk_factors": risk_factors,
        "lexical_features": features,
    }


@app.get("/", response_class=HTMLResponse)
@app.get("/ui", response_class=HTMLResponse)
@app.get("/ui/", response_class=HTMLResponse)
async def serve_frontend():
    """Web arayüzünü sunar."""
    return HTMLResponse(content=read_frontend_html(), status_code=200)


@app.get("/style.css")
@app.get("/ui/style.css")
async def serve_css():
    """Ön yüz CSS dosyasını sunar."""
    return FileResponse(os.path.join(FRONTEND_DIR, "style.css"), media_type="text/css")


@app.get("/app.js")
@app.get("/ui/app.js")
async def serve_js():
    """Ön yüz JavaScript dosyasını sunar."""
    return FileResponse(os.path.join(FRONTEND_DIR, "app.js"), media_type="application/javascript")


@app.get("/api")
async def api_root_status():
    """API servis bilgisini ve aktif uç noktaları döndürür."""
    return {
        "service": "PhishGuard AI URL Detection API",
        "version": API_VERSION,
        "docs_url": "/docs",
        "ui_url": "/ui",
        "endpoints": ACTIVE_ENDPOINTS,
    }


@app.get("/api/health")
async def health_check():
    """Servisin ve bellekteki modelin durumunu kontrol eder."""
    return {
        "status": "ok",
        "model_loaded": MODEL is not None,
        "model_type": "XGBoost Classifier",
        "feature_count": len(FEATURE_NAMES),
        "sla_max_latency_ms": 100.0,
    }


@app.get("/api/model-info")
async def get_model_info():
    """Eğitilen modellerin doğrulama metriklerini ve özellik listesini döndürür."""
    return {
        "status": "ok",
        "feature_names": FEATURE_NAMES,
        "evaluation": MODEL_METRICS,
    }


@app.post("/api/analyze")
async def analyze_url(payload: URLAnalyzeRequest):
    """Tek bir URL adresini analiz edip olasılık ve risk faktörlerini döndürür."""
    t_start = time.perf_counter()
    try:
        url_clean = validate_url_input(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    try:
        normalized_url, raw_features, model_features, is_clean_http = extract_features_for_model(url_clean)
        ordered_row = {col: model_features.get(col, 0) for col in FEATURE_NAMES}
        X_input = pd.DataFrame([ordered_row], columns=FEATURE_NAMES)

        proba = MODEL.predict_proba(X_input)[0]
        benign_prob, phishing_prob = adjust_probabilities(
            float(proba[0]), float(proba[1]), is_clean_http
        )
        latency_ms = (time.perf_counter() - t_start) * 1000

        return build_analysis_result(
            url_clean, normalized_url, raw_features, benign_prob, phishing_prob, latency_ms
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"URL analizi sırasında hata: {str(exc)}")


@app.post("/api/batch-analyze")
@app.post("/api/analyze/batch")
async def batch_analyze_urls(payload: BatchURLAnalyzeRequest):
    """Birden fazla URL adresini toplu olarak analiz eder."""
    t_batch_start = time.perf_counter()
    cleaned_urls = [str(u).strip() for u in payload.urls if u is not None and str(u).strip()]

    if not cleaned_urls:
        raise HTTPException(status_code=400, detail="Analiz edilecek geçerli bir URL bulunamadı.")
    if len(cleaned_urls) > MAX_BATCH_URLS:
        raise HTTPException(
            status_code=400,
            detail=f"Tek seferde en fazla {MAX_BATCH_URLS} URL analiz edilebilir (gönderilen: {len(cleaned_urls)}).",
        )

    valid_items: List[Tuple[str, str, Dict[str, Any], bool, float]] = []
    ordered_rows: List[Dict[str, Any]] = []
    skipped_invalid: List[Dict[str, str]] = []

    for raw_u in cleaned_urls:
        try:
            url_clean = validate_url_input(raw_u)
            t_feat = time.perf_counter()
            normalized_url, raw_feats, model_feats, is_clean_http = extract_features_for_model(url_clean)
            feat_ms = (time.perf_counter() - t_feat) * 1000
            valid_items.append((url_clean, normalized_url, raw_feats, is_clean_http, feat_ms))
            ordered_rows.append({col: model_feats.get(col, 0) for col in FEATURE_NAMES})
        except ValueError as exc:
            skipped_invalid.append({"url": raw_u, "error": str(exc)})

    if not valid_items:
        raise HTTPException(
            status_code=400,
            detail=f"Analiz edilecek geçerli bir URL bulunamadı ({skipped_invalid[0]['error']}).",
        )

    try:
        t_pred_start = time.perf_counter()
        X_batch = pd.DataFrame(ordered_rows, columns=FEATURE_NAMES)
        probas = MODEL.predict_proba(X_batch)
        pred_per_url_ms = ((time.perf_counter() - t_pred_start) * 1000) / len(valid_items)

        results: List[Dict[str, Any]] = []
        phishing_count = 0
        for idx, (url_clean, normalized_url, raw_feats, is_clean_http, feat_ms) in enumerate(valid_items):
            benign_prob, phishing_prob = adjust_probabilities(
                float(probas[idx][0]), float(probas[idx][1]), is_clean_http
            )
            item_latency_ms = feat_ms + pred_per_url_ms
            item = build_analysis_result(
                url_clean,
                normalized_url,
                raw_feats,
                benign_prob,
                phishing_prob,
                item_latency_ms,
            )
            if item["is_phishing"]:
                phishing_count += 1
            results.append(item)

        total_latency_ms = round((time.perf_counter() - t_batch_start) * 1000, 3)
        avg_latency_per_url_ms = round(total_latency_ms / len(valid_items), 3)

        return {
            "total_urls": len(valid_items),
            "phishing_count": phishing_count,
            "benign_count": len(valid_items) - phishing_count,
            "skipped_count": len(skipped_invalid),
            "skipped_invalid": skipped_invalid,
            "total_latency_ms": total_latency_ms,
            "avg_latency_per_url_ms": avg_latency_per_url_ms,
            "meets_latency_sla": bool(avg_latency_per_url_ms < 100.0),
            "results": results,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Toplu URL analizi sırasında hata: {str(exc)}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api.main:app", host="127.0.0.1", port=8000, reload=True)
