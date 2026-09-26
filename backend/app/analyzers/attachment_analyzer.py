import base64
import io
import re
import uuid
import zipfile
import hashlib
from typing import Any, Dict, List, Optional, Set

from app.analyzers.base import BaseAnalyzer
from app.models.finding import FindingModel

MACRO_EXTENSIONS = {'docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'xlam', 'doc', 'xls', 'ppt'}
EXECUTABLE_EXTENSIONS = {
    'exe', 'scr', 'vbs', 'vbe', 'js', 'jse', 'bat', 'cmd', 'ps1', 'ps1xml',
    'msi', 'msp', 'hta', 'cpl', 'jar', 'wsf', 'wsh', 'pif', 'com', 'iso',
    'img', 'dll', 'sys', 'reg'
}
ARCHIVE_EXTENSIONS = {'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz'}

OLE_HEADER = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'

SUSPICIOUS_VBA_KEYWORDS = [
    (b'autoopen', 'AutoOpen execution trigger'),
    (b'document_open', 'Document_Open automatic trigger'),
    (b'workbook_open', 'Workbook_Open automatic trigger'),
    (b'shell', 'Shell process execution command'),
    (b'wscript.shell', 'WScript.Shell execution handler'),
    (b'powershell', 'PowerShell script invocation'),
    (b'cmd.exe', 'Windows Command Prompt invocation'),
    (b'urldownloadtofile', 'URLDownloadToFile remote payload staging'),
    (b'xmlhttp', 'MSXML HTTP remote payload fetcher'),
    (b'environ', 'Environment variable access'),
    (b'createobject', 'Dynamic COM Object creation'),
]


class AttachmentAnalyzer(BaseAnalyzer):
    """
    Forensic analyzer for email attachments, macro-enabled documents,
    double extensions, and weaponized payload containers.
    Never executes binaries or macros.
    """

    @property
    def name(self) -> str:
        return "AttachmentAnalyzer"

    def _inspect_zip_archive(self, payload_bytes: bytes) -> Dict[str, Any]:
        """Safely inspects zip archive table-of-contents without extracting to disk."""
        characteristics: List[str] = []
        has_vba_bin = False
        has_embedded_ole = False
        contained_files: List[str] = []

        try:
            with zipfile.ZipFile(io.BytesIO(payload_bytes)) as z:
                contained_files = z.namelist()
                for name in contained_files:
                    name_lower = name.lower()
                    if 'vbaproject.bin' in name_lower or 'vba' in name_lower:
                        has_vba_bin = True
                        characteristics.append(f"OOXML contains VBA project binary: {name}")
                    if 'oleobject' in name_lower or 'embeddings' in name_lower:
                        has_embedded_ole = True
                        characteristics.append(f"Embedded OLE object found: {name}")
                    if 'customui' in name_lower:
                        characteristics.append(f"Custom UI ribbon modification: {name}")
                    
                    # Check if archive contains nested executable files
                    ext = name_lower.split('.')[-1] if '.' in name_lower else ''
                    if ext in EXECUTABLE_EXTENSIONS:
                        characteristics.append(f"Archive contains executable payload: {name}")
        except Exception:
            pass

        return {
            "is_valid_zip": bool(contained_files),
            "contained_files": contained_files[:20],
            "has_vba_bin": has_vba_bin,
            "has_embedded_ole": has_embedded_ole,
            "characteristics": characteristics,
        }

    def _inspect_ole_stream(self, payload_bytes: bytes) -> Dict[str, Any]:
        """Safely scans binary OLE streams for CFBF headers and macro signatures."""
        characteristics: List[str] = []
        is_cfbf_ole = payload_bytes.startswith(OLE_HEADER)
        has_vba_keywords = False
        bytes_lower = payload_bytes.lower()

        if is_cfbf_ole:
            characteristics.append("Compound File Binary Format (CFBF/OLE) header confirmed")

        if b'_vba_project' in bytes_lower or b'vba' in bytes_lower or b'attribut vb_' in bytes_lower:
            has_vba_keywords = True
            characteristics.append("VBA project stream signature identified in binary")

        for kw, desc in SUSPICIOUS_VBA_KEYWORDS:
            if kw in bytes_lower:
                characteristics.append(f"VBA API / Trigger: {desc}")

        return {
            "is_ole": is_cfbf_ole,
            "has_vba": has_vba_keywords,
            "characteristics": characteristics,
        }

    def analyze(self, investigation_id: str, parsed_evidence: Dict[str, Any]) -> List[FindingModel]:
        findings: List[FindingModel] = []
        attachments = parsed_evidence.get('attachments', [])

        for att in attachments:
            fname = att.get('filename', 'unnamed')
            ext = att.get('extension', '').lower()
            content_type = att.get('content_type', 'application/octet-stream')
            sha256_hash = att.get('sha256_hash', '')
            size_bytes = att.get('size_bytes', 0)
            payload_bytes = att.get('payload_bytes', b'')
            if not payload_bytes and att.get('payload_base64'):
                try:
                    payload_bytes = base64.b64decode(att['payload_base64'])
                except Exception:
                    payload_bytes = b''

            # 1. Double Extension Detection (e.g. invoice.pdf.exe, bonus.docx.scr)
            if att.get('has_double_extension') or (len(fname.split('.')) > 2 and fname.split('.')[-1].lower() in EXECUTABLE_EXTENSIONS):
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="DOUBLE_EXTENSION",
                    severity="HIGH",
                    confidence=0.96,
                    evidence=f"File: '{fname}' (SHA-256: {sha256_hash[:16]}...) • Size: {size_bytes} bytes",
                    explanation=f"The attachment '{fname}' utilizes a double extension technique. Attackers disguise weaponized executables as benign documents (e.g. PDF/DOCX) so users on default OS settings (where known extensions are hidden) execute malicious payloads.",
                    source=self.name,
                    related_indicators=[fname, sha256_hash, ext],
                ))

            # 2. Standalone Dangerous File Extension (.exe, .scr, .vbs, .bat, .hta, .ps1, etc.)
            if ext in EXECUTABLE_EXTENSIONS or att.get('is_dangerous_type'):
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="SUSPICIOUS_ATTACHMENT",
                    severity="HIGH",
                    confidence=0.95,
                    evidence=f"Dangerous File Extension: .{ext} on '{fname}' (MIME: {content_type}, SHA-256: {sha256_hash[:16]}...)",
                    explanation=f"The email carries an attachment with a high-risk executable or script extension (.{ext}). Legitimate enterprise communications rarely transport raw scripts or executables directly via email.",
                    source=self.name,
                    related_indicators=[fname, sha256_hash, ext],
                ))

            # 3. Macro-Enabled Document Analysis (.docm, .xlsm, .pptm or OOXML containing vbaProject.bin)
            zip_analysis = self._inspect_zip_archive(payload_bytes)
            ole_analysis = self._inspect_ole_stream(payload_bytes)

            is_macro_enabled = (
                ext in ['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'xlam'] or
                zip_analysis.get('has_vba_bin') or
                (ext in ['doc', 'xls', 'ppt'] and ole_analysis.get('has_vba'))
            )

            all_characteristics = zip_analysis.get('characteristics', []) + ole_analysis.get('characteristics', [])

            if is_macro_enabled:
                char_str = "; ".join(all_characteristics[:4]) if all_characteristics else "VBA Macro Container"
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="MACRO_ENABLED_DOCUMENT",
                    severity="HIGH",
                    confidence=0.94,
                    evidence=f"Macro-Enabled File: '{fname}' (.{ext}) • SHA-256: {sha256_hash[:16]}... • Characteristics: {char_str}",
                    explanation=f"The attachment '{fname}' is a macro-enabled Office document containing active VBA project streams or automatic execution routines. Macro-enabled documents are heavily weaponized by threat actors for initial access and malware delivery.",
                    source=self.name,
                    related_indicators=[fname, sha256_hash, ext],
                ))

            # 4. Embedded OLE Objects in Document
            if zip_analysis.get('has_embedded_ole'):
                findings.append(FindingModel(
                    id=f"FND-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=investigation_id,
                    type="EMBEDDED_OBJECT_DETECTED",
                    severity="MEDIUM",
                    confidence=0.88,
                    evidence=f"Attachment: '{fname}' contains embedded OLE objects or active components.",
                    explanation=f"The document '{fname}' contains embedded OLE objects. Attackers embed package objects or malicious scripts within harmless-looking documents to trigger secondary payloads upon user interaction.",
                    source=self.name,
                    related_indicators=[fname, sha256_hash],
                ))

        return findings
