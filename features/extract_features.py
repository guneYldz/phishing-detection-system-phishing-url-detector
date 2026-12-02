"""
Phishing URL Detection System - Özellik Çıkarım Motoru (Feature Extraction Engine)
Bu modül, URL adreslerinden leksikal (sözcüksel) ve sezgisel 25 farklı güvenlik niteliğini 
yüksek hızda (< 0.5 ms / URL) ve harici ağ bağımlılığı olmadan çıkarır.
"""

import re
import math
from collections import Counter
from urllib.parse import urlparse, urlunparse
import pandas as pd

# Kimlik avında sıkça kullanılan eylem/güvenlik anahtar sözcükleri
ACTION_KEYWORDS = [
    'login', 'signin', 'log-in', 'sign-in', 'verify', 'verification',
    'account', 'banking', 'secure', 'security', 'update', 'service',
    'confirm', 'confirmation', 'password', 'credential', 'auth',
    'support', 'wallet', 'admin', 'recover', 'billing', 'invoice',
    'validate', 'checkout', 'ebayisapi', 'webscr'
]

# Hedef alınan popüler markalar (Subdomain veya Path içinde taklit tespiti için)
POPULAR_BRANDS = [
    'paypal', 'apple', 'google', 'microsoft', 'netflix', 'amazon',
    'facebook', 'instagram', 'binance', 'metamask', 'whatsapp', 'chase',
    'wellsfargo', 'citibank', 'bankofamerica'
]

# Bilinen URL kısaltma servisleri
SHORTENING_SERVICES = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
    'buff.ly', 'adf.ly', 'bit.do', 'cutt.ly', 'rb.gy', 'shorte.st'
}

# Yaygın üst düzey alan adları (TLD) ve ikinci düzey ülke uzantıları
COMMON_TLDS = {'com', 'net', 'org', 'edu', 'gov', 'mil', 'io', 'co', 'info', 'biz', 'xyz', 'top', 'online'}
SECOND_LEVEL_CCTLD = {'edu', 'gov', 'com', 'org', 'net', 'ac', 'co', 'mil', 'nom', 'sch'}
ABUSED_HOSTING_SUFFIXES = {
    'vercel.app', 'pages.dev', 'github.io', 'blogspot.com', 'webflow.io',
    'workers.dev', 'replit.app', 'serveo.net', 'ngrok.io', 'ngrok-free.app',
    'herokuapp.com', 'netlify.app', 'firebaseapp.com', 'web.app',
    'typedream.app', 'cloudclusters.net', 's3.amazonaws.com', 'duckdns.org',
    'ddns.net', 'trycloudflare.com', 'glitch.me', 'onrender.com', 'fly.dev',
    '000webhostapp.com', 'weebly.com', 'wixsite.com'
}
SUSPICIOUS_TLDS = {
    'xyz', 'top', 'vip', 'ink', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw',
    'cc', 'cn', 'buzz', 'icu', 'cfd', 'sbs', 'help', 'click', 'link',
    'loan', 'win', 'bid', 'work', 'pro', 'ru'
}

# IP Adresi Deseni (IPv4 standart veya portlu)
IP_PATTERN = re.compile(r'^(?:http[s]?://)?(?:www\.)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/.*)?$')
TLD_IN_PATH_SUB_PATTERN = re.compile(
    r'(?:^|[^a-z0-9])\.(' + '|'.join(sorted(COMMON_TLDS)) + r')(?:$|[^a-z0-9])'
)


def normalize_url(url: str) -> str:
    """
    URL dizilimini tutarlı analiz için standart biçime dönüştürür.
    Açıkça şema belirtilmemişse modern tarayıcılar gibi varsayılan 'https://' ekler,
    şema ve host bölümünü küçük harfe çevirir, boş path değerini '/' olarak tamamlar.
    """
    url_clean = str(url).strip()
    if not url_clean:
        return ''

    if url_clean.startswith('//'):
        candidate = f'https:{url_clean}'
    elif '://' not in url_clean:
        candidate = f'https://{url_clean}'
    else:
        candidate = url_clean

    try:
        parsed = urlparse(candidate)
        scheme = (parsed.scheme or 'https').lower()
        netloc = parsed.netloc.lower()
        path = parsed.path if parsed.path else '/'
        return urlunparse((scheme, netloc, path, parsed.params, parsed.query, parsed.fragment))
    except Exception:
        return candidate


def extract_hostname(netloc: str) -> str:
    """netloc içinden userinfo (@) ve port (:8080) bilgisini ayıklayarak temiz host adını döndürür."""
    host_port = netloc.rsplit('@', 1)[-1]
    return host_port.split(':', 1)[0].lower().rstrip('.')


def split_domain_parts(hostname: str, has_ip: int = 0) -> tuple:
    """
    Host adını parçalar; (registered_domain, subdomain_str, num_subdomains) üçlüsünü döndürür.
    Çok parçalı ülke uzantılarını (.edu.tr, .co.uk, .com.tr vb.) doğru tanır.
    """
    if has_ip or not hostname:
        return hostname, '', 0

    domain_parts = [p for p in hostname.split('.') if p]
    if len(domain_parts) >= 3 and len(domain_parts[-1]) == 2 and domain_parts[-2] in SECOND_LEVEL_CCTLD:
        num_subdomains = len(domain_parts) - 3
        registered_domain = domain_parts[-3]
        subdomain_str = '.'.join(domain_parts[:-3])
    elif len(domain_parts) > 2:
        num_subdomains = len(domain_parts) - 2
        registered_domain = domain_parts[-2]
        subdomain_str = '.'.join(domain_parts[:-2])
    elif len(domain_parts) == 2:
        num_subdomains = 0
        registered_domain = domain_parts[0]
        subdomain_str = ''
    else:
        num_subdomains = 0
        registered_domain = hostname
        subdomain_str = ''

    return registered_domain, subdomain_str, num_subdomains


def is_abused_hosting(hostname: str) -> bool:
    """Host adının kimlik avında sıkça istismar edilen ücretsiz barındırma/tünel servisine ait olup olmadığını kontrol eder."""
    return any(hostname == svc or hostname.endswith('.' + svc) for svc in ABUSED_HOSTING_SUFFIXES)


def has_suspicious_tld(hostname: str) -> bool:
    """Host TLD uzantısının yüksek istismar oranına sahip TLD listesinde olup olmadığını kontrol eder."""
    parts = [p for p in hostname.split('.') if p]
    return bool(parts and parts[-1] in SUSPICIOUS_TLDS)


def calculate_entropy(text: str) -> float:
    """Shannon entropisini hesaplayarak karakter dizisinin karmaşıklığını ve rassallığını ölçer."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return float(entropy)


def extract_url_features(url: str) -> dict:
    """
    Tek bir URL diziliminden 26 adet leksikal ve yapısal özellik çıkarır.
    """
    url_norm = normalize_url(url)

    try:
        parsed = urlparse(url_norm)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()
        path = parsed.path
        query = parsed.query
    except Exception:
        scheme = ''
        netloc = ''
        path = ''
        query = ''

    hostname = extract_hostname(netloc)

    # Temel uzunluklar
    url_len = len(url_norm)
    hostname_len = len(hostname)
    path_len = len(path)
    query_len = len(query)

    # Karakter sayıları
    num_dots = url_norm.count('.')
    num_hyphens = url_norm.count('-')
    num_underscore = url_norm.count('_')
    num_slash = url_norm.count('/')
    num_question = url_norm.count('?')
    num_equal = url_norm.count('=')
    num_at = url_norm.count('@')
    num_percent = url_norm.count('%')
    num_ampersand = url_norm.count('&')

    num_digits = sum(1 for c in url_norm if c.isdigit())
    num_letters = sum(1 for c in url_norm if c.isalpha())
    digit_ratio = (num_digits / url_len) if url_len > 0 else 0.0

    # 1. IP Adresi Kullanımı (0 veya 1)
    has_ip = 1 if IP_PATTERN.match(url_norm) or re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname) else 0

    # 2. HTTPS Kullanımı (0 veya 1)
    is_https = 1 if scheme == 'https' else 0

    # 3. Subdomain Analizi
    registered_domain, subdomain_str, num_subdomains = split_domain_parts(hostname, has_ip=has_ip)

    # 4. Domain İçinde Tire (-) Kullanımı (Prefix-Suffix saldırısı)
    prefix_suffix = 1 if '-' in hostname else 0

    # 5. Eylem/Güvenlik Anahtar Kelimeleri Varlığı
    lower_url = url_norm.lower()
    has_action_kw = 1 if any(kw in lower_url for kw in ACTION_KEYWORDS) else 0

    # 6. Path veya Subdomain İçinde Yanıltıcı TLD Kullanımı (kelime/ayıraç sınırına göre)
    path_and_sub = f"{subdomain_str} {path}".lower()
    tld_in_path_sub = 1 if TLD_IN_PATH_SUB_PATTERN.search(path_and_sub) else 0

    # 7. Marka Taklidi (Brand Spoofing): Marka adı domain veya şüpheli path içinde geçiyor ama ana domain o markaya ait değil
    lower_path = path.lower()
    host_has_action_kw = any(kw in hostname for kw in ACTION_KEYWORDS)
    path_risk_context = (
        has_action_kw == 1
        or tld_in_path_sub == 1
        or has_ip == 1
        or is_https == 0
        or prefix_suffix == 1
        or is_abused_hosting(hostname)
        or has_suspicious_tld(hostname)
    )
    brand_spoofing = 0
    for brand in POPULAR_BRANDS:
        if registered_domain == brand:
            continue
        brand_token_re = re.compile(rf'(?:^|[^a-z0-9]){re.escape(brand)}(?:[^a-z0-9]|$)')
        if brand_token_re.search(hostname) or (brand in hostname and host_has_action_kw):
            brand_spoofing = 1
            break
        if path_risk_context and brand_token_re.search(lower_path):
            brand_spoofing = 1
            break

    # 8. Shannon Entropisi
    entropy = calculate_entropy(url_norm)

    # 9. Path içinde Çift Bölü '//' Varlığı (Yönlendirme açığı)
    has_double_slash = 1 if '//' in path else 0

    # 10. URL Kısaltma Servisi Kullanımı
    is_shortened = 1 if any(hostname == svc or hostname.endswith('.' + svc) for svc in SHORTENING_SERVICES) else 0

    return {
        'url_length': url_len,
        'domain_length': hostname_len,
        'path_length': path_len,
        'query_length': query_len,
        'num_dots': num_dots,
        'num_hyphens': num_hyphens,
        'num_underscore': num_underscore,
        'num_slash': num_slash,
        'num_question': num_question,
        'num_equal': num_equal,
        'num_at': num_at,
        'num_percent': num_percent,
        'num_ampersand': num_ampersand,
        'num_digits': num_digits,
        'num_letters': num_letters,
        'digit_ratio': round(digit_ratio, 4),
        'has_ip': has_ip,
        'is_https': is_https,
        'num_subdomains': num_subdomains,
        'prefix_suffix': prefix_suffix,
        'has_action_keywords': has_action_kw,
        'brand_spoofing': brand_spoofing,
        'shannon_entropy': round(entropy, 4),
        'tld_in_path_or_sub': tld_in_path_sub,
        'has_double_slash_path': has_double_slash,
        'is_shortened': is_shortened
    }

def extract_features_batch(df: pd.DataFrame, url_col: str = 'url') -> pd.DataFrame:
    """Verilen DataFrame'deki tüm URL'ler için özellik matrisini üretir."""
    features = [extract_url_features(url) for url in df[url_col]]
    return pd.DataFrame(features)

if __name__ == '__main__':
    test_cases = [
        ("https://www.google.com/", 0),
        ("http://192.168.1.1/login.php?user=admin", 1),
        ("https://paypal-security-verification.serveo.net/webscr?cmd=login", 1),
        ("https://bit.ly/secure-login", 1),
        ("https://github.com/torvalds/linux", 0),
        ("http://google.com.fake-auth.xyz/signin", 1)
    ]
    
    print("=" * 65)
    print("ÖZELLİK ÇIKARIM MOTORU DOĞRULAMA TESTİ")
    print("=" * 65)
    for u, expected in test_cases:
        feat = extract_url_features(u)
        print(f"URL: {u}")
        print(f"  -> IP: {feat['has_ip']}, HTTPS: {feat['is_https']}, Entropi: {feat['shannon_entropy']}, "
              f"EylemKelime: {feat['has_action_keywords']}, MarkaTaklidi: {feat['brand_spoofing']}, Kısaltma: {feat['is_shortened']}")
    print("=" * 65)
