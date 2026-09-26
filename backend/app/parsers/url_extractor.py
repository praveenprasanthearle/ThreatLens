import base64
import binascii
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Set, Tuple

URL_REGEX = re.compile(
    r'(?i)\b((?:https?://|ftp://|www\d{0,3}[.]|[a-z0-9.\-]+[.][a-z]{2,4}/)(?:[^\s()<>]+|\(([^\s()<>]+|(\([^\s()<>]+\)))\))+(?:\(([^\s()<>]+|(\([^\s()<>]+\)))\)|[^\s`!()\[\]{};:\'\".,<>?«»“”‘’]))'
)

HREF_REGEX = re.compile(r'(?i)href=["\'](https?://[^"\']+)["\']')
SRC_REGEX = re.compile(r'(?i)src=["\'](https?://[^"\']+)["\']')
ANCHOR_TAG_REGEX = re.compile(r'(?i)<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.DOTALL)
TAG_CLEANER_REGEX = re.compile(r'<[^>]+>')
IP_REGEX = re.compile(r'^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$')

KNOWN_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'adf.ly', 'cutt.ly', 'rebrand.ly', 'tiny.cc', 'trib.al',
    'lnkd.in', 'qr.ae', 'rb.gy', 'snip.ly', 'shorturl.at'
}

SUSPICIOUS_TLDS = {
    'xyz', 'top', 'work', 'click', 'loan', 'cfd', 'sbs', 'icu',
    'rest', 'fit', 'tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'monster',
    'zip', 'mov', 'country', 'stream', 'kim', 'download'
}
HIGH_ABUSE_TLDS = SUSPICIOUS_TLDS

REDIRECT_PARAM_NAMES = {
    'url', 'redirect', 'redirect_uri', 'redirect_url', 'dest', 'destination',
    'goto', 'target', 'next', 'link', 'out', 'r', 'u', 'to', 'forward', 'return',
    'returnto', 'return_url', 'checkout_url', 'continue'
}


class UrlExtractor:
    @staticmethod
    def extract_urls(text_content: str = "", html_content: str = "") -> List[Dict[str, Any]]:
        found_urls: Set[str] = set()
        anchor_mismatches: List[Dict[str, str]] = []

        # Extract from plain text
        if text_content:
            matches = URL_REGEX.findall(text_content)
            for m in matches:
                url = m[0] if isinstance(m, tuple) else m
                if url:
                    found_urls.add(url.strip())

        # Extract from HTML anchor tags with display text analysis
        if html_content:
            for match in ANCHOR_TAG_REGEX.finditer(html_content):
                href = match.group(1).strip()
                raw_text = match.group(2)
                clean_text = TAG_CLEANER_REGEX.sub('', raw_text).strip()
                
                if href.startswith(('http://', 'https://')):
                    found_urls.add(href)
                    
                    # Check if visible text looks like a URL pointing to a different domain
                    text_url_match = URL_REGEX.search(clean_text)
                    if text_url_match:
                        visible_url = text_url_match.group(0).strip()
                        if not visible_url.startswith(('http://', 'https://')):
                            visible_url_norm = 'http://' + visible_url
                        else:
                            visible_url_norm = visible_url
                        
                        try:
                            href_host = (urllib.parse.urlparse(href).hostname or '').lower()
                            vis_host = (urllib.parse.urlparse(visible_url_norm).hostname or '').lower()
                            if href_host and vis_host and href_host != vis_host:
                                anchor_mismatches.append({
                                    "href": href,
                                    "display_text": clean_text,
                                    "visible_url": visible_url,
                                    "href_host": href_host,
                                    "visible_host": vis_host,
                                })
                        except Exception:
                            pass

            for src in SRC_REGEX.findall(html_content):
                found_urls.add(src.strip())

        results = []
        for url in found_urls:
            analyzed = UrlExtractor.analyze_url(url, anchor_mismatches)
            results.append(analyzed)

        return results

    @staticmethod
    def _check_base64_encoded_url(val: str) -> Optional[str]:
        """Attempts to safely decode a base64 encoded URL payload."""
        val_clean = val.strip()
        if len(val_clean) < 8 or len(val_clean) > 500:
            return None
        missing_padding = len(val_clean) % 4
        if missing_padding:
            val_clean += '=' * (4 - missing_padding)
        try:
            decoded = base64.b64decode(val_clean, validate=True).decode('utf-8', errors='ignore')
            if decoded.startswith(('http://', 'https://')):
                return decoded
        except Exception:
            pass
        try:
            decoded = base64.urlsafe_b64decode(val_clean).decode('utf-8', errors='ignore')
            if decoded.startswith(('http://', 'https://')):
                return decoded
        except Exception:
            pass
        return None

    @staticmethod
    def analyze_url(raw_url: str, anchor_mismatches: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
        url = raw_url.strip()
        if not url.startswith(('http://', 'https://', 'ftp://')):
            url = 'http://' + url

        parsed = urllib.parse.urlparse(url)
        netloc = parsed.netloc.lower()
        hostname = parsed.hostname or ''
        port = parsed.port
        path = parsed.path
        query = parsed.query

        # Detect IP-based URL
        is_ip = bool(IP_REGEX.match(hostname))

        # Detect URL Shorteners
        is_shortener = hostname in KNOWN_SHORTENERS or any(hostname.endswith('.' + s) for s in KNOWN_SHORTENERS)

        # Detect Punycode (IDN homograph attack)
        is_punycode = 'xn--' in hostname

        # Extract TLD and domain components
        parts = hostname.split('.')
        tld = parts[-1] if len(parts) > 1 else ''
        is_suspicious_tld = tld in SUSPICIOUS_TLDS

        excessive_subdomains = len(parts) > 4
        has_at_symbol = '@' in url
        has_hex_encoding = bool(re.search(r'%[0-9a-fA-F]{2}', url))

        # Open redirect & encoded payload parameter detection
        open_redirect_target: Optional[str] = None
        has_open_redirect_param = False
        encoded_url_payload: Optional[str] = None

        if query:
            query_params = urllib.parse.parse_qs(query, keep_blank_values=False)
            for param_name, values in query_params.items():
                param_lower = param_name.lower()
                for val in values:
                    if param_lower in REDIRECT_PARAM_NAMES or 'url' in param_lower or 'dest' in param_lower:
                        if val.startswith(('http://', 'https://', '//')):
                            has_open_redirect_param = True
                            open_redirect_target = val
                            break
                    b64_url = UrlExtractor._check_base64_encoded_url(val)
                    if b64_url:
                        encoded_url_payload = b64_url
                        has_open_redirect_param = True
                        open_redirect_target = b64_url
                        break

        display_mismatch_info: Optional[Dict[str, str]] = None
        if anchor_mismatches:
            for mismatch in anchor_mismatches:
                if mismatch.get('href') == raw_url or mismatch.get('href') == url:
                    display_mismatch_info = mismatch
                    break

        return {
            "original_url": raw_url,
            "normalized_url": url,
            "scheme": parsed.scheme,
            "domain": hostname,
            "port": port,
            "path": path,
            "query": query,
            "is_ip_address": is_ip,
            "is_shortener": is_shortener,
            "is_punycode": is_punycode,
            "tld": tld,
            "is_suspicious_tld": is_suspicious_tld,
            "excessive_subdomains": excessive_subdomains,
            "has_userinfo_at": has_at_symbol,
            "has_hex_encoding": has_hex_encoding,
            "has_open_redirect_param": has_open_redirect_param,
            "open_redirect_target": open_redirect_target,
            "encoded_url_payload": encoded_url_payload,
            "display_mismatch": display_mismatch_info,
        }
