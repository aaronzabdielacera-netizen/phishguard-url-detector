"""
Feature Extractor for URL Phishing Detection
Project: Detection and Classification of Phishing URLs Using Machine Learning Techniques
Standalone Cyber Intelligence System

Strictly implements safe passive lexical/structural feature extraction.
Does NOT open, download, or execute the target URL.
"""

import re
import math
from urllib.parse import urlparse

SHORTENING_SERVICES = {
    'bit.ly', 'goo.gl', 'shorte.st', 'go2l.ink', 'x.co', 'ow.ly', 't.co', 'tinyurl',
    'tr.im', 'is.gd', 'cli.gs', 'yfrog.com', 'migre.me', 'ff.im', 'tiny.cc', 'url4.eu',
    'twit.ac', 'su.pr', 'twurl.nl', 'snipurl.com', 'short.to', 'budurl.com', 'ping.fm',
    'post.ly', 'just.as', 'bkite.com', 'snipr.com', 'fic.kr', 'loopt.us', 'doiop.com',
    'short.ie', 'kl.am', 'wp.me', 'rubyurl.com', 'om.ly', 'to.ly', 'bit.do', 't.ly',
    'lnkd.in', 'db.tt', 'qr.ae', 'adf.ly', 'bitly.com', 'cur.lv', 'tinyurl.com',
    'ow.ly', 'rebrand.ly', 'bl.ink', 'shorturl.at', 'cutt.ly', 'soo.gd', 's.id'
}

SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'verify', 'verification', 'update', 'upgrade', 'banking',
    'bank', 'account', 'secure', 'security', 'confirm', 'password', 'credential',
    'authenticate', 'wallet', 'crypto', 'support', 'recover', 'billing', 'invoice',
    'paypal', 'appleid', 'netflix', 'amazon', 'ebayisapi', 'webscr', 'suspended',
    'locked', 'security-alert', 'limited', 'validate', 'unusual', 'activity'
]

SUSPICIOUS_TLDS = {
    '.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.buzz', '.work',
    '.icu', '.rest', '.cam', '.fit', '.live', '.click', '.monster', '.surf',
    '.tokyo', '.party', '.country', '.kim', '.science', '.gdn', '.racing'
}

def calculate_entropy(text):
    """Calculate Shannon entropy to detect algorithmic/randomized strings"""
    if not text:
        return 0.0
    entropy = 0
    length = len(text)
    freq = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)

def is_ip_address(host):
    """Check if host is an IPv4 or IPv6 address or hexadecimal encoded IP"""
    ipv4_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
    ipv6_pattern = r'^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$'
    hex_pattern = r'^0x[0-9a-fA-F]+'
    clean_host = host.split(':')[0]
    return bool(re.match(ipv4_pattern, clean_host) or re.match(ipv6_pattern, clean_host) or re.match(hex_pattern, clean_host))

def extract_features(raw_url):
    """
    Extracts comprehensive lexical and structural features from a URL string.
    Returns:
    - uci_vector: 30-feature dict matching UCI dataset columns (-1, 0, 1)
    - lexical_metrics: detailed numerical indicators (lengths, counts, ratios)
    - risk_factors: list of identified warning signals or safe markers
    - risk_score: calculated heuristic risk index (0 - 100)
    """
    url = raw_url.strip()
    if not url.startswith(('http://', 'https://', 'ftp://')):
        url_for_parse = 'http://' + url
    else:
        url_for_parse = url

    parsed = urlparse(url_for_parse)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path
    query = parsed.query
    full_url = raw_url

    # Host without port
    host = netloc.split(':')[0]
    port = parsed.port

    # 1. having_IP_Address: -1 if IP, 1 if Legitimate domain
    has_ip = is_ip_address(host)
    feat_ip = -1 if has_ip else 1

    # 2. URL_Length: <54 -> 1, 54-75 -> 0, >75 -> -1
    url_len = len(full_url)
    if url_len < 54:
        feat_url_len = 1
    elif 54 <= url_len <= 75:
        feat_url_len = 0
    else:
        feat_url_len = -1

    # 3. Shortening_Service: -1 if shortener, 1 otherwise
    has_shortener = any(s in host for s in SHORTENING_SERVICES)
    feat_shortener = -1 if has_shortener else 1

    # 4. having_At_Symbol: -1 if '@' present, 1 otherwise
    has_at = '@' in full_url
    feat_at = -1 if has_at else 1

    # 5. double_slash_redirecting: -1 if '//' appears after position 7
    post_scheme_url = full_url.split('://', 1)[-1] if '://' in full_url else full_url
    has_double_slash = '//' in post_scheme_url
    feat_double_slash = -1 if has_double_slash else 1

    # 6. Prefix_Suffix: -1 if '-' in domain host, 1 otherwise
    has_prefix_suffix = '-' in host
    feat_prefix_suffix = -1 if has_prefix_suffix else 1

    # 7. having_Sub_Domain: count dots in host
    # Standard: example.com has 1 dot. www.example.com has 2 dots.
    # > 2 dots -> Phishing (-1), 2 dots -> Suspicious (0), <= 1 dot -> Legitimate (1)
    dots_in_host = host.count('.')
    if dots_in_host <= 1:
        feat_subdomain = 1
    elif dots_in_host == 2:
        feat_subdomain = 0
    else:
        feat_subdomain = -1

    # 8. SSLfinal_State: 1 if https, -1 if http
    has_https = scheme == 'https'
    feat_ssl = 1 if has_https else -1

    # 9. Domain_registeration_length (lexical heuristic based on domain depth/structure)
    feat_domain_reg = 1 if not has_ip and not has_shortener and feat_subdomain >= 0 else -1

    # 10. Favicon: static lexical default
    feat_favicon = 1

    # 11. port: non-standard port (-1), standard (1)
    has_abnormal_port = port is not None and port not in (80, 443)
    feat_port = -1 if has_abnormal_port else 1

    # 12. HTTPS_token: 'https' or 'http' in domain string (-1), else 1
    has_https_in_domain = 'https' in host or 'http' in host.replace('http://', '')
    feat_https_token = -1 if has_https_in_domain else 1

    # 13. Request_URL: lexical heuristic
    feat_req_url = 1 if not has_ip and not has_double_slash else -1

    # 14. URL_of_Anchor: lexical anchor heuristic
    feat_anchor = 0

    # 15. Links_in_tags
    feat_links_in_tags = 0

    # 16. SFH (Server Form Handler): suspicious keywords in query/path
    feat_sfh = -1 if any(k in path.lower() or k in query.lower() for k in ['login', 'signin', 'auth']) and not has_https else 1

    # 17. Submitting_to_email: 'mailto:' in URL
    has_mailto = 'mailto:' in full_url.lower()
    feat_email = -1 if has_mailto else 1

    # 18. Abnormal_URL: host doesn't exist or is empty
    has_abnormal_host = not host or len(host) < 3
    feat_abnormal = -1 if has_abnormal_host else 1

    # 19. Redirect
    feat_redirect = -1 if has_double_slash else 0

    # 20. on_mouseover
    feat_mouseover = 1

    # 21. RightClick
    feat_rightclick = 1

    # 22. popUpWidnow
    feat_popup = 1

    # 23. Iframe
    feat_iframe = 1

    # 24. age_of_domain
    feat_age = 1 if not has_shortener and not has_ip else -1

    # 25. DNSRecord
    feat_dns = 1 if not has_ip else -1

    # 26. web_traffic
    feat_traffic = 0

    # 27. Page_Rank
    feat_pagerank = 0

    # 28. Google_Index
    feat_google_index = 1 if not has_shortener else -1

    # 29. Links_pointing_to_page
    feat_links_pointing = 0

    # 30. Statistical_report: suspicious keywords or high-risk TLD
    matched_tlds = [tld for tld in SUSPICIOUS_TLDS if host.endswith(tld)]
    has_suspicious_tld = len(matched_tlds) > 0
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_url.lower()]

    feat_statistical = -1 if has_suspicious_tld or len(matched_keywords) >= 2 else 1

    uci_vector = {
        'having_IP_Address': feat_ip,
        'URL_Length': feat_url_len,
        'Shortining_Service': feat_shortener,
        'having_At_Symbol': feat_at,
        'double_slash_redirecting': feat_double_slash,
        'Prefix_Suffix': feat_prefix_suffix,
        'having_Sub_Domain': feat_subdomain,
        'SSLfinal_State': feat_ssl,
        'Domain_registeration_length': feat_domain_reg,
        'Favicon': feat_favicon,
        'port': feat_port,
        'HTTPS_token': feat_https_token,
        'Request_URL': feat_req_url,
        'URL_of_Anchor': feat_anchor,
        'Links_in_tags': feat_links_in_tags,
        'SFH': feat_sfh,
        'Submitting_to_email': feat_email,
        'Abnormal_URL': feat_abnormal,
        'Redirect': feat_redirect,
        'on_mouseover': feat_mouseover,
        'RightClick': feat_rightclick,
        'popUpWidnow': feat_popup,
        'Iframe': feat_iframe,
        'age_of_domain': feat_age,
        'DNSRecord': feat_dns,
        'web_traffic': feat_traffic,
        'Page_Rank': feat_pagerank,
        'Google_Index': feat_google_index,
        'Links_pointing_to_page': feat_links_pointing,
        'Statistical_report': feat_statistical
    }

    # Lexical metrics
    total_dots = full_url.count('.')
    total_hyphens = full_url.count('-')
    total_special = len(re.findall(r'[^a-zA-Z0-9.:/?=&#_%-]', full_url))
    digit_count = sum(c.isdigit() for c in full_url)
    digit_ratio = round((digit_count / url_len) * 100, 1) if url_len > 0 else 0
    entropy = calculate_entropy(host)

    # 17 pure URL-only features (scheme and www. stripped to prevent dataset shortcut bias)
    stripped_url = re.sub(r'^(?:https?|ftp)://', '', full_url.strip(), flags=re.IGNORECASE)
    stripped_url = re.sub(r'^www\.', '', stripped_url, flags=re.IGNORECASE)
    stripped_host = re.sub(r'^www\.', '', host, flags=re.IGNORECASE)
    stripped_len = len(stripped_url)
    stripped_dots_in_host = stripped_host.count('.')
    tld_part = stripped_host.rsplit('.', 1)[-1] if '.' in stripped_host and not has_ip else ''
    obf_count = len(re.findall(r'%[0-9a-fA-F]{2}', stripped_url)) + (1 if '@' in stripped_url else 0)
    letter_count = sum(c.isalpha() for c in stripped_url)
    stripped_digits = sum(c.isdigit() for c in stripped_url)
    equals_count = stripped_url.count('=')
    qmark_count = stripped_url.count('?')
    amp_count = stripped_url.count('&')
    other_special = sum(1 for c in stripped_url if not c.isalnum() and c not in ('=', '?', '&'))
    safe_len = max(stripped_len, 1)

    phiusiil_vector = {
        'URLLength': stripped_len,
        'DomainLength': len(stripped_host),
        'IsDomainIP': 1 if has_ip else 0,
        'TLDLength': len(tld_part),
        'NoOfSubDomain': max(0, stripped_dots_in_host - 1),
        'HasObfuscation': 1 if obf_count > 0 else 0,
        'NoOfObfuscatedChar': obf_count,
        'ObfuscationRatio': round(obf_count / safe_len, 3),
        'NoOfLettersInURL': letter_count,
        'LetterRatioInURL': round(letter_count / safe_len, 3),
        'NoOfDegitsInURL': stripped_digits,
        'DegitRatioInURL': round(stripped_digits / safe_len, 3),
        'NoOfEqualsInURL': equals_count,
        'NoOfQMarkInURL': qmark_count,
        'NoOfAmpersandInURL': amp_count,
        'NoOfOtherSpecialCharsInURL': other_special,
        'SpacialCharRatioInURL': round((equals_count + qmark_count + amp_count + other_special) / safe_len, 3),
    }

    # Risk signals and explanations
    risk_factors = []
    safe_factors = []

    if has_ip:
        risk_factors.append({
            'type': 'danger',
            'feature': 'IP Address Host',
            'desc': f"Host is raw IP ({host}) rather than a registered domain name."
        })
    else:
        safe_factors.append({
            'type': 'safe',
            'feature': 'Named Domain',
            'desc': 'Host uses a standard domain name instead of a direct IP.'
        })

    if has_https:
        safe_factors.append({
            'type': 'safe',
            'feature': 'HTTPS Protocol',
            'desc': 'URL uses encrypted HTTPS scheme.'
        })
    else:
        risk_factors.append({
            'type': 'warning',
            'feature': 'Insecure HTTP',
            'desc': 'URL uses unencrypted HTTP protocol.'
        })

    if has_shortener:
        risk_factors.append({
            'type': 'danger',
            'feature': 'URL Shortener',
            'desc': f"URL uses a known link-shortening service that masks the real destination."
        })

    if has_at:
        risk_factors.append({
            'type': 'danger',
            'feature': '@ Symbol Obfuscation',
            'desc': "URL contains '@' which browsers use to ignore credentials in host authentication."
        })

    if has_double_slash:
        risk_factors.append({
            'type': 'danger',
            'feature': 'Double Slash Redirect',
            'desc': "URL contains '//' after the protocol, often used for stealth redirection."
        })

    if has_prefix_suffix:
        risk_factors.append({
            'type': 'warning',
            'feature': 'Hyphenated Domain',
            'desc': f"Domain contains hyphen (-) separator ('{host}'), commonly seen in brand impersonation."
        })

    if feat_subdomain == -1:
        risk_factors.append({
            'type': 'danger',
            'feature': 'Excessive Subdomains',
            'desc': f"Domain has {dots_in_host} dots (subdomain nesting), hiding the actual root domain."
        })

    if has_https_in_domain:
        risk_factors.append({
            'type': 'danger',
            'feature': 'Deceptive HTTPS Token',
            'desc': "The text 'https' is embedded inside the domain name to deceive users."
        })

    if has_abnormal_port:
        risk_factors.append({
            'type': 'warning',
            'feature': 'Non-Standard Port',
            'desc': f"Connection specifies non-standard port :{port}."
        })

    if has_suspicious_tld:
        risk_factors.append({
            'type': 'warning',
            'feature': 'High-Risk TLD',
            'desc': f"Domain uses high-abuse top-level domain ({', '.join(matched_tlds)})."
        })

    if matched_keywords:
        risk_factors.append({
            'type': 'danger' if len(matched_keywords) >= 2 else 'warning',
            'feature': 'Targeted Keywords',
            'desc': f"Contains phishing-related sensitive terms: {', '.join(matched_keywords[:4])}."
        })

    if url_len > 75:
        risk_factors.append({
            'type': 'warning',
            'feature': 'Abnormal Length',
            'desc': f"URL length is {url_len} characters (long URLs often conceal malicious payloads)."
        })

    if entropy > 4.2:
        risk_factors.append({
            'type': 'warning',
            'feature': 'High Domain Entropy',
            'desc': f"Domain randomness score is high ({entropy}), indicating possible DGA/algorithmic generation."
        })

    lexical_metrics = {
        'url_length': url_len,
        'domain': host,
        'scheme': scheme or 'none',
        'subdomains_count': max(0, dots_in_host - 1),
        'dots_count': total_dots,
        'hyphens_count': total_hyphens,
        'special_chars_count': total_special,
        'digit_count': digit_count,
        'digit_ratio': digit_ratio,
        'entropy': entropy,
        'suspicious_keywords': matched_keywords,
        'suspicious_tld': matched_tlds,
        'has_ip': has_ip,
        'has_shortener': has_shortener,
        'has_at': has_at,
        'has_https': has_https
    }

    return {
        'url': full_url,
        'uci_vector': uci_vector,
        'phiusiil_vector': phiusiil_vector,
        'lexical_metrics': lexical_metrics,
        'risk_factors': risk_factors,
        'safe_factors': safe_factors
    }

if __name__ == '__main__':
    test_urls = [
        "https://www.google.com/search?q=machine+learning",
        "http://paypal-verification-account-update.xyz/login.php?user=alert",
        "http://192.168.1.50/banking/signin.html",
        "https://bit.ly/3xAlertUpdate"
    ]
    for u in test_urls:
        res = extract_features(u)
        print(f"\n--- URL: {u} ---")
        print("Risk factors:", len(res['risk_factors']))
        print("Metrics:", res['lexical_metrics'])
