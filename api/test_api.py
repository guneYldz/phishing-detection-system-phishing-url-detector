"""
Phishing URL Tespit Sistemi - API, Web Arayüzü, Güvenlik ve Docker Dağıtım Doğrulama Testleri
Web arayüzü, tekil/toplu URL analizi, edge-case normalizasyon, XSS/girdi doğrulama,
gecikme SLA (<100 ms), güvenlik başlıkları ve Docker yapılandırmalarını test eder.
"""

import os
import sys
import time
import json
from fastapi.testclient import TestClient

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from api.main import app, MAX_BATCH_URLS, API_VERSION

client = TestClient(app)


def measure_get(path: str):
    t0 = time.perf_counter()
    resp = client.get(path)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    return resp, elapsed_ms


def verify_docker_and_infra() -> dict:
    """Dockerfile, docker-compose.yml, .dockerignore ve requirements.txt bütünlüğünü doğrular."""
    t0 = time.perf_counter()
    dockerfile_path = os.path.join(PROJECT_ROOT, "Dockerfile")
    compose_path = os.path.join(PROJECT_ROOT, "docker-compose.yml")
    dockerignore_path = os.path.join(PROJECT_ROOT, ".dockerignore")
    req_path = os.path.join(PROJECT_ROOT, "requirements.txt")

    for p in (dockerfile_path, compose_path, dockerignore_path, req_path):
        assert os.path.exists(p), f"Eksik altyapı dosyası: {p}"

    with open(dockerfile_path, "r", encoding="utf-8") as f:
        df_content = f.read()
    assert "FROM python:3.11-slim" in df_content
    assert "USER appuser" in df_content
    assert "EXPOSE 8000" in df_content
    assert "HEALTHCHECK" in df_content
    assert "api.main:app" in df_content
    for layer in ("features/", "models/", "frontend/", "api/"):
        assert layer in df_content, f"Dockerfile katmanı eksik: {layer}"

    with open(compose_path, "r", encoding="utf-8") as f:
        dc_content = f.read()
    assert not dc_content.lstrip().startswith("version:"), "docker-compose.yml içinde eski 'version' alanı bulunmamalı"
    assert "phishguard-ai" in dc_content
    assert "8000:8000" in dc_content
    assert "healthcheck:" in dc_content
    assert "no-new-privileges:true" in dc_content

    with open(dockerignore_path, "r", encoding="utf-8") as f:
        di_content = f.read()
    for excluded in ("veriseti/", "hafta5rapor/", "pdf/", "api/static/", "mesaj_gecmisi.txt", ".git/"):
        assert excluded in di_content, f".dockerignore içinde hariç tutma eksik: {excluded}"

    with open(req_path, "r", encoding="utf-8") as f:
        req_content = f.read().lower()
    for pkg in ("fastapi", "uvicorn", "pydantic", "xgboost", "scikit-learn", "pandas", "numpy", "joblib", "httpx"):
        assert pkg in req_content, f"requirements.txt içinde paket eksik: {pkg}"

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
    return {
        "dockerfile_valid": True,
        "docker_compose_valid": True,
        "dockerignore_valid": True,
        "requirements_valid": True,
        "check_latency_ms": elapsed_ms,
    }


def run_api_tests():
    print("=" * 72)
    print(f"PHISHGUARD AI (v{API_VERSION}) - PRE-LAUNCH QA VE DOĞRULAMA TESTLERİ")
    print("=" * 72)

    endpoint_latencies = {}

    # 1. Web arayüzü, statik dosyalar ve HTTP güvenlik başlıkları
    r_root, lat_root = measure_get("/")
    assert r_root.status_code == 200
    assert "PhishGuard AI" in r_root.text and "Toplu URL Tarama" in r_root.text
    assert 'href="style.css"' in r_root.text and 'src="app.js"' in r_root.text
    assert "<script>" not in r_root.text, "CSP uyumluluğu için inline <script> bulunmamalı"
    assert lat_root < 100.0

    # Güvenlik başlıkları kontrolü
    assert r_root.headers.get("x-content-type-options") == "nosniff"
    assert r_root.headers.get("x-frame-options") == "DENY"
    assert "default-src 'self'" in r_root.headers.get("content-security-policy", "")

    r_ui, lat_ui = measure_get("/ui")
    assert r_ui.status_code == 200
    assert "PhishGuard AI" in r_ui.text
    assert lat_ui < 100.0

    r_css, lat_css = measure_get("/static/style.css")
    assert r_css.status_code == 200 and ".topbar" in r_css.text and ":root" in r_css.text
    assert client.get("/style.css").status_code == 200
    assert client.get("/ui/style.css").status_code == 200

    r_js, lat_js = measure_get("/static/app.js")
    assert r_js.status_code == 200
    for marker in ("analyzeSingleUrl", "analyzeBatchUrls", "escapeHtml", "textContent", "phishguard_history_v1"):
        assert marker in r_js.text, f"app.js içinde beklenen işaretçi eksik: {marker}"
    assert client.get("/app.js").status_code == 200
    assert client.get("/ui/app.js").status_code == 200

    endpoint_latencies["ui_avg_ms"] = round((lat_root + lat_ui) / 2, 3)
    endpoint_latencies["static_avg_ms"] = round((lat_css + lat_js) / 2, 3)
    print(
        f"[OK] GET /, /ui, /static/* + CSP/Güvenlik başlıkları doğrulandı "
        f"(HTML Ort: {endpoint_latencies['ui_avg_ms']} ms, CSS/JS Ort: {endpoint_latencies['static_avg_ms']} ms)"
    )

    # 2. Servis, sağlık ve model bilgisi kontrolleri
    r_api, lat_api = measure_get("/api")
    assert r_api.status_code == 200
    api_data = r_api.json()
    assert api_data["version"] == API_VERSION
    assert "/api/batch-analyze" in api_data.get("endpoints", [])
    endpoint_latencies["api_root_ms"] = lat_api
    print(f"[OK] GET /api -> Sürüm: {api_data['version']} ({lat_api} ms)")

    r_health, lat_health = measure_get("/api/health")
    assert r_health.status_code == 200
    h_data = r_health.json()
    assert h_data["status"] == "ok" and h_data["model_loaded"] is True
    assert h_data["feature_count"] == 26
    assert h_data["sla_max_latency_ms"] == 100.0
    endpoint_latencies["health_ms"] = lat_health
    print(f"[OK] GET /api/health -> Model hazır ({h_data['feature_count']} özellik, {lat_health} ms)")

    r_info, lat_info = measure_get("/api/model-info")
    assert r_info.status_code == 200
    info_data = r_info.json()
    assert info_data["status"] == "ok" and len(info_data["feature_names"]) == 26
    endpoint_latencies["model_info_ms"] = lat_info
    print(f"[OK] GET /api/model-info -> Model metrikleri alındı ({lat_info} ms)")

    # 3. Tekil URL analizi ve kapsamlı meşru / phishing doğrulaması
    benign_cases = [
        # Protokolsüz meşru domainler
        "google.com",
        "www.google.com",
        "firat.edu.tr",
        "github.com",
        "wikipedia.org/wiki/Python",
        # Protokollü meşru URL'ler
        "https://google.com",
        "https://google.com/",
        "https://www.google.com/search?q=test",
        "https://www.firat.edu.tr/",
        "https://www.firat.edu.tr/tr",
        "https://www.youtube.com/watch?v=Z7_fQqhQfto",
        "https://github.com/torvalds/linux",
        "https://www.amazon.co.uk/",
    ]

    phishing_cases = [
        # IP tabanlı
        "http://192.168.1.105/banking/login.php?session=98123",
        "192.168.1.105/login.php",
        # Marka taklidi + şüpheli keyword / TLD
        "http://paypal-secure-login.account-update.xyz/verify?user=admin",
        "paypal-secure-login.xyz",
        "https://apple-id-support-verify.serveo.net/signin",
        "https://account-verification-update.top/login",
        # '@' karakteri içeren kimlik avı
        "https://paypal.com@evil-site.xyz/signin",
        "http://user@evil.com/login",
        # Kısaltılmış URL servisleri
        "https://bit.ly/secure-login",
        "bit.ly/3xYzAbC",
    ]

    samples = [(u, 0) for u in benign_cases] + [(u, 1) for u in phishing_cases]

    single_latencies = []
    single_correct = 0

    print("\n--- Tekil URL Analizi (/api/analyze) ---")
    for url, expected in samples:
        resp = client.post("/api/analyze", json={"url": url})
        assert resp.status_code == 200, f"Beklenmeyen HTTP kodu ({url}): {resp.status_code} {resp.text}"
        data = resp.json()
        assert data["latency_ms"] < 100.0, f"SLA aşıldı ({url}): {data['latency_ms']} ms"
        assert data["meets_latency_sla"] is True
        assert isinstance(data["risk_factors"], list) and len(data["risk_factors"]) >= 1
        assert len(data["lexical_features"]) == 26
        assert data["prediction"] == expected, (
            f"Yanlış sınıflandırma! URL={url} Beklenen={expected} "
            f"Alınan={data['prediction']} (p={data['phishing_probability']})"
        )
        single_correct += 1
        single_latencies.append(data["latency_ms"])
        print(
            f"  -> {url[:52]:52s} | {data['label']:8s} | "
            f"p={data['phishing_probability']:.4f} | {data['latency_ms']:.3f} ms"
        )

    # Kanonik tutarlılık: protokolsüz, trailing slash'sız, büyük harfli varyasyonlar aynı sonucu üretmeli
    canon_variants = ["google.com", "https://google.com", "https://google.com/", "HTTPS://GOOGLE.COM"]
    canon_results = [client.post("/api/analyze", json={"url": v}).json() for v in canon_variants]
    assert all(r["normalized_url"] == "https://google.com/" for r in canon_results)
    assert len({r["phishing_probability"] for r in canon_results}) == 1, "Kanonik varyantlar farklı skor üretti"
    print(f"[OK] Kanonik normalizasyon tutarlılığı doğrulandı ({len(canon_variants)} varyant -> p={canon_results[0]['phishing_probability']})")

    avg_single_lat = round(sum(single_latencies) / len(single_latencies), 3)
    max_single_lat = round(max(single_latencies), 3)
    endpoint_latencies["analyze_avg_ms"] = avg_single_lat
    endpoint_latencies["analyze_max_ms"] = max_single_lat

    # 4. Toplu URL tarama testleri
    print("\n--- Toplu URL Tarama (/api/batch-analyze) ---")
    batch_urls = [u for u, _ in samples]
    r_batch = client.post("/api/batch-analyze", json={"urls": batch_urls})
    assert r_batch.status_code == 200
    b_data = r_batch.json()

    assert b_data["total_urls"] == len(batch_urls)
    assert b_data["phishing_count"] == len(phishing_cases)
    assert b_data["benign_count"] == len(benign_cases)
    assert len(b_data["results"]) == len(batch_urls)
    assert b_data["avg_latency_per_url_ms"] < 100.0
    assert b_data["meets_latency_sla"] is True

    batch_correct = sum(
        1 for idx, item in enumerate(b_data["results"]) if item["prediction"] == samples[idx][1]
    )
    assert batch_correct == len(samples)

    # Karışık geçerli + geçersiz URL listesi toleransı ve /api/analyze/batch takma adı
    r_mixed = client.post(
        "/api/analyze/batch",
        json={"urls": ["google.com", "javascript:alert(1)", "http://192.168.1.1/login.php"]},
    )
    assert r_mixed.status_code == 200
    m_data = r_mixed.json()
    assert m_data["total_urls"] == 2
    assert m_data["skipped_count"] == 1
    assert len(m_data["skipped_invalid"]) == 1

    endpoint_latencies["batch_total_ms"] = b_data["total_latency_ms"]
    endpoint_latencies["batch_avg_per_url_ms"] = b_data["avg_latency_per_url_ms"]
    print(
        f"[OK] POST /api/batch-analyze -> {b_data['total_urls']}/{b_data['total_urls']} doğru | "
        f"Phishing: {b_data['phishing_count']}, Benign: {b_data['benign_count']} | "
        f"Toplam: {b_data['total_latency_ms']} ms | Ort/URL: {b_data['avg_latency_per_url_ms']} ms"
    )

    # 5. Geçersiz girdi, XSS payload ve sınır durumu testleri
    print("\n--- Hata, XSS ve Sınır Durumu Testleri ---")
    t_err0 = time.perf_counter()

    invalid_single_payloads = [
        ("", (400, 422)),
        ("   ", (400,)),
        ("abc", (400,)),
        ("http://", (400,)),
        ("https://999.999.1.1/login", (400,)),
        ("https://example.com:99999/test", (400,)),
        ("https://bad..domain.com", (400,)),
        ("ftp://example.com/file", (400,)),
        ("javascript:alert(1)", (400,)),
        ("<script>alert(1)</script>", (400,)),
        ("https://evil.com/?q=<img src=x onerror=alert(1)>", (400,)),
    ]
    for bad_url, allowed_codes in invalid_single_payloads:
        resp_bad = client.post("/api/analyze", json={"url": bad_url})
        assert resp_bad.status_code in allowed_codes, (
            f"Geçersiz girdi reddedilmedi: {bad_url!r} -> {resp_bad.status_code}"
        )

    # URL path içinde boşluksuz XSS payloadı varsa reddedilmese bile PHISHING dönmeli
    r_xss_path = client.post("/api/analyze", json={"url": "https://example.com/<script>alert(1)</script>"})
    assert r_xss_path.status_code == 200
    assert r_xss_path.json()["prediction"] == 1
    assert r_xss_path.json()["latency_ms"] < 100.0

    r_empty_batch = client.post("/api/batch-analyze", json={"urls": []})
    assert r_empty_batch.status_code in (400, 422)

    r_blank_batch = client.post("/api/batch-analyze", json={"urls": ["", "   "]})
    assert r_blank_batch.status_code == 400

    r_all_invalid_batch = client.post("/api/batch-analyze", json={"urls": ["javascript:alert(1)", "abc"]})
    assert r_all_invalid_batch.status_code == 400

    over_limit_urls = [f"https://example{i}.com" for i in range(MAX_BATCH_URLS + 1)]
    r_over_limit = client.post("/api/batch-analyze", json={"urls": over_limit_urls})
    assert r_over_limit.status_code == 400

    total_err_cases = len(invalid_single_payloads) + 5
    err_tests_avg_ms = round(((time.perf_counter() - t_err0) * 1000) / total_err_cases, 3)
    endpoint_latencies["error_tests_avg_ms"] = err_tests_avg_ms
    print(f"[OK] Hata, XSS ve sınır durumu testleri ({total_err_cases} senaryo) geçildi (Ort: {err_tests_avg_ms} ms/test)")

    # 6. Docker ve altyapı dosyaları doğrulaması
    print("\n--- Docker ve Altyapı Doğrulaması ---")
    docker_check = verify_docker_and_infra()
    endpoint_latencies["docker_config_check_ms"] = docker_check["check_latency_ms"]
    print(
        f"[OK] Dockerfile, docker-compose.yml, .dockerignore ve requirements.txt doğrulandı "
        f"({docker_check['check_latency_ms']} ms)"
    )

    summary = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "week": 7,
        "version": API_VERSION,
        "scope": "Pre-launch QA: Web arayüzü, edge-case normalizasyon, XSS/girdi doğrulama, toplu tarama ve Docker hazırlık",
        "sample_test_count": len(samples),
        "single_sample_accuracy": round(single_correct / len(samples), 4),
        "batch_sample_accuracy": round(batch_correct / len(samples), 4),
        "avg_inference_latency_ms": avg_single_lat,
        "max_inference_latency_ms": max_single_lat,
        "batch_total_latency_ms": b_data["total_latency_ms"],
        "batch_avg_latency_per_url_ms": b_data["avg_latency_per_url_ms"],
        "endpoint_latencies_ms": endpoint_latencies,
        "error_cases_passed": total_err_cases,
        "docker_readiness": docker_check,
        "sla_100ms_passed": True,
    }

    out_path = os.path.join(PROJECT_ROOT, "models", "api_benchmark_results.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print("=" * 72)
    print(
        f"TÜM TESTLER %100 GEÇİLDİ ({len(samples)}/{len(samples)} doğruluk) | "
        f"Tekil Ort: {avg_single_lat} ms | Toplu Ort/URL: {b_data['avg_latency_per_url_ms']} ms (<100 ms)"
    )
    print("=" * 72)


if __name__ == "__main__":
    run_api_tests()
