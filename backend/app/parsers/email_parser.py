import base64
import email
from email import policy
from email.utils import parseaddr, getaddresses
import hashlib
import re
from typing import Any, Dict, List, Optional, Set, Union
from app.parsers.url_extractor import UrlExtractor
from app.parsers.header_parser import HeaderParser

IPV4_REGEX = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
DANGEROUS_EXTENSIONS = {
    'exe', 'scr', 'vbs', 'vbe', 'js', 'jse', 'bat', 'cmd', 'ps1', 'ps1xml',
    'msi', 'msp', 'hta', 'cpl', 'jar', 'wsf', 'wsh', 'pif', 'com', 'iso',
    'img', 'docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'xlam'
}


class EmailParser:
    @staticmethod
    def parse_raw_eml(raw_content: Union[str, bytes]) -> Dict[str, Any]:
        """Parses raw RFC 822/5322 .eml content into a structured forensics dictionary."""
        if isinstance(raw_content, str):
            raw_bytes = raw_content.encode('utf-8', errors='replace')
        else:
            raw_bytes = raw_content

        # Compute SHA-256 hash of raw input
        sha256_hash = hashlib.sha256(raw_bytes).hexdigest()

        # Parse MIME message with standard modern policy
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)

        # 1. Envelope & Headers
        from_header = msg.get('From', '')
        from_display, from_email = parseaddr(from_header)
        from_domain = from_email.split('@')[-1].lower() if '@' in from_email else ''

        to_headers = msg.get_all('To', [])
        to_list = [{'display_name': d, 'email': e} for d, e in getaddresses(to_headers)]

        cc_headers = msg.get_all('Cc', [])
        cc_list = [{'display_name': d, 'email': e} for d, e in getaddresses(cc_headers)]

        bcc_headers = msg.get_all('Bcc', [])
        bcc_list = [{'display_name': d, 'email': e} for d, e in getaddresses(bcc_headers)]

        subject = msg.get('Subject', '')
        date_str = msg.get('Date', '')
        message_id = msg.get('Message-ID', '')
        reply_to = msg.get('Reply-To', '')
        return_path = msg.get('Return-Path', '')

        # All raw headers normalized into a dictionary
        all_headers: Dict[str, str] = {}
        for k, v in msg.items():
            all_headers[k.lower()] = str(v)

        received_headers: List[str] = [str(r) for r in msg.get_all('Received', [])]

        # 2. Header Forensics & Authentication
        auth_results = HeaderParser.parse_authentication_results(all_headers)
        received_chain = HeaderParser.parse_received_chain(received_headers)
        inconsistencies = HeaderParser.detect_sender_inconsistencies(
            from_email=from_email,
            reply_to_email=reply_to,
            return_path_email=return_path,
        )

        # 3. Body and Attachments extraction
        plain_text_parts: List[str] = []
        html_parts: List[str] = []
        attachments: List[Dict[str, Any]] = []
        embedded_images: List[Dict[str, Any]] = []

        IMAGE_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'svg', 'tiff'}

        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get_content_disposition() or '')

            # Check if this part is an attachment or image
            filename = part.get_filename()
            if filename or content_disposition in ['attachment', 'inline']:
                payload = part.get_payload(decode=True) or b''
                fname = filename or 'unnamed_part'
                ext = fname.split('.')[-1].lower() if '.' in fname else ''
                att_hash = hashlib.sha256(payload).hexdigest()

                # Detect double extension (e.g. invoice.pdf.exe)
                has_double_ext = False
                name_parts = fname.split('.')
                if len(name_parts) > 2:
                    second_last_ext = name_parts[-2].lower()
                    if second_last_ext in ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'txt', 'jpg', 'png', 'csv']:
                        if ext in DANGEROUS_EXTENSIONS:
                            has_double_ext = True

                payload_b64 = base64.b64encode(payload).decode('ascii') if payload else ''

                att_info = {
                    "filename": fname,
                    "extension": ext,
                    "content_type": content_type,
                    "size_bytes": len(payload),
                    "sha256_hash": att_hash,
                    "is_dangerous_type": ext in DANGEROUS_EXTENSIONS,
                    "has_double_extension": has_double_ext,
                    "payload_base64": payload_b64,
                }

                if content_disposition == 'attachment' or (filename and content_type != 'text/plain' and content_type != 'text/html'):
                    attachments.append(att_info)

                if content_type.startswith('image/') or ext in IMAGE_EXTENSIONS:
                    embedded_images.append({
                        "filename": fname,
                        "content_type": content_type,
                        "size_bytes": len(payload),
                        "sha256_hash": att_hash,
                        "payload_base64": payload_b64,
                    })

            elif content_type == 'text/plain' and content_disposition != 'attachment':
                payload_str = part.get_content()
                if isinstance(payload_str, str):
                    plain_text_parts.append(payload_str)
            elif content_type == 'text/html' and content_disposition != 'attachment':
                payload_str = part.get_content()
                if isinstance(payload_str, str):
                    html_parts.append(payload_str)

        full_plain_text = "\n\n".join(plain_text_parts)
        full_html = "\n\n".join(html_parts)

        # Extract data-URI images from HTML (e.g. <img src="data:image/png;base64,..." />)
        data_uri_matches = re.findall(
            r'data:(image/[a-zA-Z0-9\+\-]+);base64,([A-Za-z0-9+/=]+)',
            full_html
        )
        for idx, (mime, b64data) in enumerate(data_uri_matches):
            try:
                img_bytes = base64.b64decode(b64data)
                img_hash = hashlib.sha256(img_bytes).hexdigest()
                embedded_images.append({
                    "filename": f"inline_data_uri_{idx+1}.{mime.split('/')[-1]}",
                    "content_type": mime,
                    "size_bytes": len(img_bytes),
                    "sha256_hash": img_hash,
                    "payload_base64": b64data,
                })
            except Exception:
                pass

        # 4. URLs, Domains, and IPs extraction
        extracted_urls = UrlExtractor.extract_urls(
            text_content=full_plain_text,
            html_content=full_html,
        )

        domains: Set[str] = set()
        if from_domain:
            domains.add(from_domain)
        if inconsistencies.get('reply_to_domain'):
            domains.add(inconsistencies['reply_to_domain'])
        for u in extracted_urls:
            if u.get('domain'):
                domains.add(u['domain'])

        ips: Set[str] = set()
        for hop in received_chain:
            if hop.get('ip'):
                ips.add(hop['ip'])
        for u in extracted_urls:
            if u.get('is_ip_address') and u.get('domain'):
                ips.add(u['domain'])

        # Determine Originating IP (from the earliest valid external hop or client-ip in auth/headers)
        originating_ip = None
        for hop in reversed(received_chain):
            if hop.get('ip') and not hop.get('is_private_ip'):
                originating_ip = hop['ip']
                break

        if not originating_ip:
            # Check client-ip in Received-SPF
            rec_spf = all_headers.get('received-spf', '')
            client_ip_match = re.search(r'client-ip=([0-9.]+)', rec_spf)
            if client_ip_match:
                originating_ip = client_ip_match.group(1)

        return {
            "sha256_hash": sha256_hash,
            "raw_size_bytes": len(raw_bytes),
            "sender": {
                "display_name": from_display,
                "email": from_email,
                "domain": from_domain,
            },
            "recipients": {
                "to": to_list,
                "cc": cc_list,
                "bcc": bcc_list,
            },
            "subject": subject,
            "date": date_str,
            "message_id": message_id,
            "reply_to": reply_to,
            "return_path": return_path,
            "authentication": auth_results,
            "inconsistencies": inconsistencies,
            "received_chain": received_chain,
            "originating_ip": originating_ip,
            "body": {
                "plain_text": full_plain_text,
                "html": full_html,
                "has_plain_text": bool(full_plain_text.strip()),
                "has_html": bool(full_html.strip()),
            },
            "attachments": attachments,
            "embedded_images": embedded_images,
            "urls": extracted_urls,
            "domains": sorted(list(domains)),
            "ips": sorted(list(ips)),
            "raw_headers": all_headers,
        }
