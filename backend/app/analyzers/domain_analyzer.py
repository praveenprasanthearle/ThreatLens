import uuid
import re
import idna
from typing import Any, Dict, List, Optional, Set, Tuple

from app.analyzers.base import BaseAnalyzer
from app.models.finding import FindingModel

PROTECTED_BRANDS = {
    "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com", "azure.com"],
    "paypal": ["paypal.com"],
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com", "gmail.com"],
    "amazon": ["amazon.com", "aws.amazon.com"],
    "chase": ["chase.com"],
    "bankofamerica": ["bankofamerica.com"],
    "wellsfargo": ["wellsfargo.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "meta.com"],
    "instagram": ["instagram.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "docusign": ["docusign.com"],
    "adobe": ["adobe.com"],
}

# Common leetspeak / character substitutions
CHAR_SUBSTITUTIONS = {
    '0': 'o',
    '1': 'l',
    '3': 'e',
    '4': 'a',
    '5': 's',
    '8': 'b',
    '@': 'a',
    'vv': 'w',
    'rn': 'm',
}

# Cyrillic & Greek homoglyphs mapped to Latin
HOMOGLYPH_MAP = {
    '\u0430': 'a',  # Cyrillic small letter a
    '\u0441': 'c',  # Cyrillic small letter es
    '\u0435': 'e',  # Cyrillic small letter ie
    '\u043e': 'o',  # Cyrillic small letter o
    '\u0440': 'p',  # Cyrillic small letter er
    '\u0445': 'x',  # Cyrillic small letter ha
    '\u0443': 'y',  # Cyrillic small letter u
    '\u0455': 's',  # Cyrillic small letter dze
    '\u0456': 'i',  # Cyrillic small letter byelorussian-ukrainian i
    '\u0458': 'j',  # Cyrillic small letter je
    '\u03bf': 'o',  # Greek small letter omicron
    '\u03b1': 'a',  # Greek small letter alpha
    '\u03bd': 'v',  # Greek small letter nu
    '\u03c1': 'p',  # Greek small letter rho
}


def levenshtein_distance(s1: str, s2: str) -> int:
    """Calculates standard Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]


def normalize_substitutions(text: str) -> str:
    """Replaces common leetspeak/substitution characters with their standard counterparts."""
    res = text.lower()
    for sub, target in CHAR_SUBSTITUTIONS.items():
        res = res.replace(sub, target)
    return res


def normalize_homoglyphs(text: str) -> Tuple[str, bool]:
    """Replaces Unicode Cyrillic/Greek homoglyphs with Latin equivalents. Returns (normalized_text, has_homoglyphs)."""
    has_homoglyphs = False
    chars = []
    for ch in text:
        if ch in HOMOGLYPH_MAP:
            has_homoglyphs = True
            chars.append(HOMOGLYPH_MAP[ch])
        else:
            chars.append(ch)
    return "".join(chars), has_homoglyphs


class DomainAnalyzer(BaseAnalyzer):
    @property
    def name(self) -> str:
        return "DomainAnalyzer"

    def _check_domain_lookalike(self, candidate_domain: str) -> Optional[Tuple[str, str, int, Dict[str, str]]]:
        """
        Multi-signal evaluation of candidate_domain against protected enterprise brands.
        Returns (brand_name, match_reason, distance, indicator_signals) if suspicious, None otherwise.
        """
        domain_lower = candidate_domain.lower().strip()
        
        # Check Punycode decoding
        is_punycode = 'xn--' in domain_lower
        decoded_domain = domain_lower
        if is_punycode:
            try:
                decoded_domain = idna.decode(domain_lower)
            except Exception:
                pass

        # Check Homoglyphs
        homoglyph_norm, has_homoglyphs = normalize_homoglyphs(decoded_domain)

        domain_parts = homoglyph_norm.split('.')
        if len(domain_parts) < 2:
            return None

        # Check Subdomain Brand Masquerade (e.g. microsoft.com.attacker.xyz)
        # If any sub-part contains a brand domain like 'microsoft.com' or 'paypal.com' while root domain differs
        root_domain = ".".join(domain_parts[-2:])
        subdomain_part = ".".join(domain_parts[:-2])

        for brand, legitimate_domains in PROTECTED_BRANDS.items():
            # If domain is genuinely the legitimate brand domain or official subdomain, skip
            if any(homoglyph_norm == legit or homoglyph_norm.endswith('.' + legit) for legit in legitimate_domains):
                continue

            # Signal 1: Subdomain Brand Masquerade
            for legit in legitimate_domains:
                if (legit in subdomain_part or legit.replace('.', '-') in subdomain_part) and root_domain not in legitimate_domains:
                    indicators = {
                        "Brand Similarity": "HIGH",
                        "Homoglyph": "DETECTED" if has_homoglyphs else "NO",
                        "Punycode": "YES" if is_punycode else "NO",
                        "Suspicious Subdomain": "YES (Brand masquerade in subdomain)",
                        "Hyphen Manipulation": "YES" if '-' in domain_lower else "NO",
                    }
                    return (brand, f"Subdomain masquerade: legitimate brand identifier '{legit}' placed in subdomain of unauthorized root '{root_domain}'", 0, indicators)

            # Signal 2: Leetspeak & Homoglyph Substitution
            main_token = domain_parts[0] if len(domain_parts) == 2 else domain_parts[-2]
            normalized_domain = normalize_substitutions(homoglyph_norm)
            cleaned_no_hyphens = normalized_domain.replace('-', '')
            raw_no_hyphens = homoglyph_norm.replace('-', '')

            if brand in cleaned_no_hyphens and brand not in raw_no_hyphens:
                indicators = {
                    "Brand Similarity": "HIGH",
                    "Homoglyph": "DETECTED" if has_homoglyphs else "NO",
                    "Punycode": "YES" if is_punycode else "NO",
                    "Suspicious Subdomain": "NO",
                    "Hyphen Manipulation": "YES" if '-' in domain_lower else "NO",
                }
                return (brand, f"Character substitution / leetspeak homoglyph detected mimicking brand '{brand}'", 1, indicators)

            # Signal 3: Keyword Stuffing with Hyphens (e.g. secure-microsoft-portal.xyz)
            if brand in homoglyph_norm or brand in cleaned_no_hyphens:
                indicators = {
                    "Brand Similarity": "HIGH",
                    "Homoglyph": "DETECTED" if has_homoglyphs else "NO",
                    "Punycode": "YES" if is_punycode else "NO",
                    "Suspicious Subdomain": "YES" if len(domain_parts) > 2 else "NO",
                    "Hyphen Manipulation": "YES" if '-' in domain_lower else "NO",
                }
                return (brand, f"Protected brand keyword '{brand}' found embedded within untrusted domain '{candidate_domain}'", 0, indicators)

            # Signal 4: Levenshtein edit distance on sub-tokens (edit distance 1 or 2)
            sub_tokens = [main_token] + main_token.split('-') + [p for p in domain_parts[:-1]]
            for tok in set(sub_tokens):
                tok_norm = normalize_substitutions(tok)
                dist = levenshtein_distance(tok_norm, brand)
                if 0 < dist <= 2 and len(brand) >= 4 and len(tok) >= 4:
                    indicators = {
                        "Brand Similarity": "HIGH" if dist == 1 else "MEDIUM",
                        "Homoglyph": "DETECTED" if has_homoglyphs else "NO",
                        "Punycode": "YES" if is_punycode else "NO",
                        "Suspicious Subdomain": "NO",
                        "Hyphen Manipulation": "YES" if '-' in domain_lower else "NO",
                    }
                    return (brand, f"High string similarity (Levenshtein distance {dist}) to protected brand '{brand}'", dist, indicators)

        return None

    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        findings: List[FindingModel] = []
        domains: Set[str] = set(parsed_evidence.get('domains', []))
        sender_domain = parsed_evidence.get('sender', {}).get('domain', '')
        if sender_domain:
            domains.add(sender_domain)

        for d in domains:
            if not d:
                continue
            lookalike_result = self._check_domain_lookalike(d)
            if lookalike_result:
                brand, reason, dist, indicators = lookalike_result
                ind_str = " | ".join(f"{k}: {v}" for k, v in indicators.items())

                # Check if it's specifically a subdomain masquerade vs homoglyph vs standard lookalike
                if "Subdomain masquerade" in reason:
                    finding_type = "SUBDOMAIN_BRAND_MASQUERADE"
                    explanation = f"The domain '{d}' executes a subdomain masquerade attack. Attackers place trusted brand names (e.g. {brand.capitalize()}) into the subdomains of an attacker-controlled root domain to mislead visual verification."
                elif indicators.get("Homoglyph") == "DETECTED" or indicators.get("Punycode") == "YES":
                    finding_type = "HOMOGLYPH_DOMAIN_DETECTED"
                    explanation = f"The domain '{d}' employs Unicode homoglyphs or Punycode IDN encoding to visually spoof '{brand.capitalize()}'. Attackers use lookalike non-Latin glyphs that render identically to Latin characters in standard email clients."
                else:
                    finding_type = "LOOKALIKE_DOMAIN_DETECTED"
                    explanation = f"The domain '{d}' closely mimics legitimate brand infrastructure ({brand.capitalize()}). Reason: {reason}. Indicators: {ind_str}."

                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type=finding_type,
                    severity="HIGH",
                    confidence=0.94 if finding_type == "SUBDOMAIN_BRAND_MASQUERADE" else 0.92,
                    evidence=f"Target Brand: {brand.capitalize()} | Domain: {d} | Signals: [{ind_str}]",
                    explanation=explanation,
                    source=self.name,
                    related_indicators=[d, brand, finding_type],
                ))

        return findings
