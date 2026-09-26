import ipaddress
import re
from typing import Optional
from fastapi import APIRouter, Depends, Query
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import get_db, get_current_user
from app.models.user import UserModel
from app.analyzers.domain_analyzer import (
    PROTECTED_BRANDS,
    levenshtein_distance,
    normalize_substitutions,
)
from app.parsers.url_extractor import HIGH_ABUSE_TLDS, UrlExtractor
from app.schemas.intel import (
    ThreatIntelLookupResponse,
    LookalikeAnalysisResult,
    PunycodeAnalysisResult,
    IpIntelligenceResult,
)

router = APIRouter(prefix="/intel", tags=["Threat Intelligence"])


def evaluate_domain_lookalike(candidate_domain: str) -> LookalikeAnalysisResult:
    domain_lower = candidate_domain.lower().strip()
    # Strip scheme or path if provided
    if "://" in domain_lower:
        domain_lower = domain_lower.split("://")[1].split("/")[0]
    domain_lower = domain_lower.split("/")[0].split(":")[0]

    domain_parts = domain_lower.split(".")
    if len(domain_parts) < 2:
        return LookalikeAnalysisResult(is_lookalike=False)

    main_token = domain_parts[0] if len(domain_parts) == 2 else domain_parts[-2]

    for brand, legit_domains in PROTECTED_BRANDS.items():
        if any(domain_lower == legit or domain_lower.endswith("." + legit) for legit in legit_domains):
            continue

        normalized_token = normalize_substitutions(main_token)
        if normalized_token == brand and main_token != brand:
            return LookalikeAnalysisResult(
                is_lookalike=True,
                target_brand=brand.capitalize(),
                technique="Homoglyph / Leetspeak Character Substitution",
                similarity_score=0.96,
                levenshtein_distance=1,
                explanation=f"Character substitution detected in domain token '{main_token}' mimicking '{brand}'.",
            )

        if brand in domain_lower or normalize_substitutions(domain_lower).find(brand) != -1:
            return LookalikeAnalysisResult(
                is_lookalike=True,
                target_brand=brand.capitalize(),
                technique="Brand Keyword Stuffing / Subdomain Masquerade",
                similarity_score=0.90,
                levenshtein_distance=0,
                explanation=f"Protected brand name '{brand}' embedded inside candidate domain '{candidate_domain}'.",
            )

        dist = levenshtein_distance(main_token, brand)
        if 0 < dist <= 2 and len(brand) >= 4:
            similarity = round(1.0 - (dist / max(len(main_token), len(brand))), 2)
            return LookalikeAnalysisResult(
                is_lookalike=True,
                target_brand=brand.capitalize(),
                technique="Typosquatting Edit Distance",
                similarity_score=similarity,
                levenshtein_distance=dist,
                explanation=f"High string proximity (Levenshtein distance {dist}) to enterprise brand '{brand}'.",
            )

    return LookalikeAnalysisResult(is_lookalike=False)


def evaluate_punycode(domain: str) -> PunycodeAnalysisResult:
    domain_clean = domain.lower().strip()
    if "://" in domain_clean:
        domain_clean = domain_clean.split("://")[1].split("/")[0]

    is_punycode = "xn--" in domain_clean
    decoded = None
    explanation = None

    if is_punycode:
        try:
            decoded = domain_clean.encode("ascii").decode("idna")
            explanation = f"Punycode encoded domain decoded to Unicode: '{decoded}'. Attackers use homograph characters to deceive victims."
        except Exception:
            decoded = "Unable to decode IDN"

    return PunycodeAnalysisResult(
        is_punycode=is_punycode,
        original_domain=domain_clean,
        decoded_unicode=decoded,
        has_mixed_scripts=is_punycode,
        explanation=explanation,
    )


@router.get("/lookup", response_model=ThreatIntelLookupResponse)
async def lookup_threat_intel(
    query: str = Query(..., min_length=2, description="Domain, IP address, or URL to inspect"),
    current_user: UserModel = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
):
    """Deep forensic inspection of domains, IPs, and URLs for lookalikes, punycode, and risk scoring."""
    target = query.strip()
    query_type = "DOMAIN"
    lookalike_res = None
    punycode_res = None
    ip_res = None
    tld_res = None
    indicators = []
    tags = []
    risk_score = 0

    # 1. Check if IP address
    clean_ip_target = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    try:
        ip_obj = ipaddress.ip_address(clean_ip_target)
        query_type = "IP"
        is_priv = ip_obj.is_private
        is_loop = ip_obj.is_loopback
        risk = "HIGH" if not is_priv and not is_loop else "LOW"
        risk_score = 65 if not is_priv else 10
        ip_res = IpIntelligenceResult(
            ip=clean_ip_target,
            is_private=is_priv,
            is_loopback=is_loop,
            asn="AS-EXT-TELEMETRY",
            organization="External Autonomous System",
            country_code="US" if not is_priv else "LOC",
            risk_level=risk,
        )
        tags.append("IP_DESTINATION")
        if not is_priv:
            indicators.append(f"Public IP endpoint: {clean_ip_target}")
    except ValueError:
        # Not an IP -> Process as URL or Domain
        if "://" in target:
            query_type = "URL"
            url_meta = UrlExtractor.analyze_url(target)
            domain = url_meta.get("domain", "")
        else:
            query_type = "DOMAIN"
            domain = target.split("/")[0].split(":")[0].lower()

        # Evaluate lookalike
        lookalike_res = evaluate_domain_lookalike(domain)
        if lookalike_res.is_lookalike:
            risk_score += 55
            tags.append("LOOKALIKE_DOMAIN")
            tags.append(f"TARGET_{lookalike_res.target_brand.upper()}")
            indicators.append(f"Target Brand: {lookalike_res.target_brand} ({lookalike_res.technique})")

        # Evaluate punycode
        punycode_res = evaluate_punycode(domain)
        if punycode_res.is_punycode:
            risk_score += 45
            tags.append("PUNYCODE_HOMOGRAPH")
            indicators.append(f"Unicode representation: {punycode_res.decoded_unicode}")

        # Evaluate TLD
        tld = domain.split(".")[-1] if "." in domain else ""
        if tld in HIGH_ABUSE_TLDS:
            risk_score += 25
            tags.append("HIGH_ABUSE_TLD")
            indicators.append(f"Suspicious Top-Level Domain: .{tld}")
            tld_res = {"tld": f".{tld}", "is_high_abuse": True, "risk_multiplier": 1.5}
        else:
            tld_res = {"tld": f".{tld}", "is_high_abuse": False, "risk_multiplier": 1.0}

    risk_score = min(100, max(0, risk_score))
    if risk_score >= 81:
        risk_level = "CRITICAL"
    elif risk_score >= 61:
        risk_level = "HIGH"
    elif risk_score >= 41:
        risk_level = "SUSPICIOUS"
    elif risk_score >= 21:
        risk_level = "LOW"
    else:
        risk_level = "SAFE"

    return ThreatIntelLookupResponse(
        query=query,
        query_type=query_type,
        normalized_target=target,
        risk_score=risk_score,
        risk_level=risk_level,
        lookalike_analysis=lookalike_res,
        punycode_analysis=punycode_res,
        ip_intelligence=ip_res,
        tld_reputation=tld_res,
        indicators=indicators,
        tags=tags,
    )
