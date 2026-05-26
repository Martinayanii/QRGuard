import re
import urllib.parse
import difflib
import requests

# Daftar layanan pemendek URL (URL Shortener) yang umum
SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", 
    "buff.ly", "ow.ly", "cutt.ly", "s.id"
]

# Kata-kata kunci mencurigakan yang sering dipakai pada serangan phishing
SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", 
    "banking", "wallet", "password", "auth", "confirm", "recovery", "invoice"
]

# Target umum typosquatting (domain resmi)
TARGET_BRANDS = [
    "paypal", "google", "facebook", "instagram", "whatsapp", 
    "microsoft", "apple", "netflix", "amazon", "bca", "bri", "mandiri", "bni"
]

def check_openphish_blacklist(url):
    """
    Pengecekan sederhana ke OpenPhish feed terbuka (data sekunder).
    Sebagai optimasi pada production, feed ini idealnya di-cache lokal.
    Untuk keperluan pengujian sistem, kita lakukan request simulasi dengan timeout singkat.
    """
    try:
        # Mengambil feed daftar phishing aktif
        response = requests.get("https://openphish.com/feed.txt", timeout=3)
        if response.status_code == 200:
            if url in response.text:
                return True
    except Exception as e:
        # Jika gagal akses internet, log/ignore
        pass
    return False

def analyze_url(url):
    """
    Menganalisis URL berdasarkan metode Rule-Based Detection dan Blacklist.
    Menggunakan akumulasi indikator sesuai Bab 3.4
    """
    if '://' not in url:
        parsed_url = "http://" + url
    else:
        parsed_url = url
        
    parsed = urllib.parse.urlparse(parsed_url)
    domain = parsed.netloc.lower()
    
    reasons = []
    indicators_count = 0
    
    # Aturan 1: Pemeriksaan Protokol (HTTP vs HTTPS)
    if url.startswith('http://'):
        reasons.append("Koneksi tidak terenkripsi (menggunakan HTTP biasa, bukan HTTPS).")
        indicators_count += 1
        
    # Aturan 2: Analisis leksikal domain (Typosquatting & Keyword)
    lexical_threat = False
    domain_without_port = domain.split(':')[0]
    subdomains = domain_without_port.split('.')
    
    # a. Deteksi kata kunci
    found_words = [word for word in SUSPICIOUS_WORDS if re.search(r'\b' + word + r'\b', url.lower())]
    if found_words:
        reasons.append(f"Terdapat kata kunci mencurigakan pada URL ({', '.join(found_words)}).")
        lexical_threat = True
        
    # b. Deteksi typosquatting dengan kemiripan string
    for sub in subdomains:
        for brand in TARGET_BRANDS:
            if sub != brand and len(sub) > 3:
                similarity = difflib.SequenceMatcher(None, sub, brand).ratio()
                # Jika kemiripan >= 70%, contoh paypa1 vs paypal
                if similarity >= 0.7:
                    reasons.append(f"Indikasi typosquatting: domain '{sub}' menyerupai situs resmi '{brand}'.")
                    lexical_threat = True

    if lexical_threat:
        indicators_count += 1
        
    # Aturan 3: Deteksi URL shortener
    if any(shortener in domain for shortener in SHORTENERS):
        reasons.append(f"Terdeteksi menggunakan layanan URL Shortener ({domain}).")
        indicators_count += 1
        
    # Aturan 4: Pengecekan karakter mencurigakan
    suspicious_chars = False
    if "@" in url:
        reasons.append("Terdapat simbol '@' pada URL (biasa digunakan menyembunyikan domain asli).")
        suspicious_chars = True
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$", domain):
        reasons.append("Menggunakan IP Address alih-alih nama domain.")
        suspicious_chars = True
    if len(subdomains) > 4 and "www" not in subdomains[0]:
        reasons.append("Jumlah subdomain yang berlebihan.")
        suspicious_chars = True
    if domain.count("-") > 1:
        reasons.append("Penggunaan tanda hubung (-) yang berlebihan pada domain.")
        suspicious_chars = True

    if suspicious_chars:
        indicators_count += 1

    # Aturan 5: Pencocokan Blacklist (OpenPhish)
    is_blacklisted = check_openphish_blacklist(url)
    if is_blacklisted:
        reasons.append("URL terdaftar dalam database blacklist phishing (OpenPhish).")
        
    # Klasifikasi Hasil:
    # Aman: 0 indikator
    # Mencurigakan: 1-2 indikator
    # Berbahaya: 3 atau lebih indikator ATAU terdeteksi di blacklist
    is_malicious = False
    
    if is_blacklisted or indicators_count >= 3:
        is_malicious = True
        severity = "Berbahaya"
    elif indicators_count > 0:
        severity = "Mencurigakan"
    else:
        severity = "Aman"
        reasons.append("Tidak ditemukan indikator ancaman pada URL.")

    return {
        "url": url,
        "is_malicious": is_malicious,
        "score": indicators_count,  # Mengirim nilai indikator sebagai "score"
        "severity": severity,
        "reasons": reasons
    }
