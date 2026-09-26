import re
import ipaddress
from typing import Any, Dict, List, Optional

IPV4_REGEX = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
IPV6_REGEX = re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b')


class HeaderParser:
    @staticmethod
    def parse_authentication_results(headers: Dict[str, Any]) -> Dict[str, Any]:
        """Parses SPF, DKIM, and DMARC authentication verdicts from email headers."""
        auth_results_header = headers.get('authentication-results', '')
        received_spf_header = headers.get('received-spf', '')
        dkim_sig_header = headers.get('dkim-signature', '')

        # Defaults
        spf_status = "none"
        spf_details = ""
        dkim_status = "none"
        dkim_details = ""
        dmarc_status = "none"
        dmarc_details = ""

        # 1. Parse Authentication-Results header
        if auth_results_header:
            auth_str = str(auth_results_header).lower()

            # SPF match in auth-results
            spf_match = re.search(r'spf=(\w+)(?:\s+\(([^)]+)\))?', auth_str)
            if spf_match:
                spf_status = spf_match.group(1).lower()
                spf_details = spf_match.group(2) or ""

            # DKIM match in auth-results
            dkim_match = re.search(r'dkim=(\w+)(?:\s+\(([^)]+)\))?', auth_str)
            if dkim_match:
                dkim_status = dkim_match.group(1).lower()
                dkim_details = dkim_match.group(2) or ""

            # DMARC match in auth-results
            dmarc_match = re.search(r'dmarc=(\w+)(?:\s+\(([^)]+)\))?', auth_str)
            if dmarc_match:
                dmarc_status = dmarc_match.group(1).lower()
                dmarc_details = dmarc_match.group(2) or ""

        # 2. Fallback to Received-SPF if SPF not determined
        if spf_status == "none" and received_spf_header:
            spf_header_str = str(received_spf_header).strip()
            first_word = spf_header_str.split()[0].lower() if spf_header_str else ""
            if first_word in ["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"]:
                spf_status = first_word
                spf_details = spf_header_str

        # 3. Comprehensive DKIM-Signature presence & parameter extraction
        dkim_domain = ""
        dkim_selector = ""
        dkim_algorithm = ""
        dkim_canonicalization = ""
        dkim_headers = ""
        dkim_key_length: Optional[int] = None
        
        if dkim_sig_header:
            sig_str = str(dkim_sig_header)
            d_match = re.search(r'd=([^;\s]+)', sig_str)
            s_match = re.search(r's=([^;\s]+)', sig_str)
            a_match = re.search(r'a=([^;\s]+)', sig_str)
            c_match = re.search(r'c=([^;\s]+)', sig_str)
            h_match = re.search(r'h=([^;\s]+)', sig_str)
            
            if d_match:
                dkim_domain = d_match.group(1)
            if s_match:
                dkim_selector = s_match.group(1)
            if a_match:
                dkim_algorithm = a_match.group(1).lower()
            if c_match:
                dkim_canonicalization = c_match.group(1)
            if h_match:
                dkim_headers = h_match.group(1)
            if dkim_status == "none":
                dkim_status = "present"

        return {
            "spf": {
                "status": spf_status,
                "details": spf_details,
                "passed": spf_status == "pass",
            },
            "dkim": {
                "status": dkim_status,
                "domain": dkim_domain,
                "selector": dkim_selector,
                "algorithm": dkim_algorithm,
                "canonicalization": dkim_canonicalization,
                "headers": dkim_headers,
                "key_length": dkim_key_length,
                "details": dkim_details,
                "passed": dkim_status == "pass",
            },
            "dmarc": {
                "status": dmarc_status,
                "details": dmarc_details,
                "passed": dmarc_status == "pass",
            },
        }

    @staticmethod
    def parse_received_chain(received_headers: List[str]) -> List[Dict[str, Any]]:
        """Parses multiple Received: headers into an ordered forensic hop chain."""
        hops = []
        for idx, raw_hop in enumerate(received_headers):
            hop_str = ' '.join(raw_hop.split())

            # Extract from host
            from_match = re.search(r'from\s+([^\s;()]+(?:\s+\([^)]+\))?)', hop_str, re.IGNORECASE)
            from_host = from_match.group(1) if from_match else "unknown"

            # Extract by host
            by_match = re.search(r'by\s+([^\s;()]+(?:\s+\([^)]+\))?)', hop_str, re.IGNORECASE)
            by_host = by_match.group(1) if by_match else "unknown"

            # Extract protocol (with ESMTP, with SMTP, etc.)
            with_match = re.search(r'with\s+([^\s;]+)', hop_str, re.IGNORECASE)
            protocol = with_match.group(1) if with_match else "SMTP"

            # Extract IP addresses in hop
            ips = IPV4_REGEX.findall(hop_str)
            hop_ip = ips[0] if ips else None

            # Check if IP is RFC 1918 private or loopback
            is_private_ip = False
            if hop_ip:
                try:
                    ip_obj = ipaddress.ip_address(hop_ip)
                    # Exclude local loopbacks and standard RFC 1918 private networks
                    is_private_ip = ip_obj.is_loopback or ip_obj.is_link_local or (
                        ip_obj in ipaddress.ip_network('10.0.0.0/8') or
                        ip_obj in ipaddress.ip_network('172.16.0.0/12') or
                        ip_obj in ipaddress.ip_network('192.168.0.0/16')
                    )
                except ValueError:
                    pass

            # Timestamp extraction (after semicolon)
            timestamp_str = ""
            if ';' in hop_str:
                timestamp_str = hop_str.split(';')[-1].strip()

            hops.append({
                "hop_number": idx + 1,
                "from_host": from_host,
                "by_host": by_host,
                "protocol": protocol,
                "ip": hop_ip,
                "is_private_ip": is_private_ip,
                "timestamp": timestamp_str,
                "raw_hop": hop_str,
            })

        return hops

    @staticmethod
    def detect_sender_inconsistencies(
        from_email: str,
        reply_to_email: Optional[str] = None,
        return_path_email: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Detects domain mismatches between From, Reply-To, and Return-Path."""
        def get_domain(email_addr: Optional[str]) -> str:
            if not email_addr or '@' not in email_addr:
                return ''
            return email_addr.split('@')[-1].lower().strip('> \t')

        from_domain = get_domain(from_email)
        reply_to_domain = get_domain(reply_to_email)
        return_path_domain = get_domain(return_path_email)

        reply_to_mismatch = bool(reply_to_domain and from_domain and reply_to_domain != from_domain)
        return_path_mismatch = bool(return_path_domain and from_domain and return_path_domain != from_domain)

        return {
            "from_domain": from_domain,
            "reply_to_domain": reply_to_domain,
            "return_path_domain": return_path_domain,
            "reply_to_mismatch": reply_to_mismatch,
            "return_path_mismatch": return_path_mismatch,
            "has_inconsistency": reply_to_mismatch or return_path_mismatch,
        }
