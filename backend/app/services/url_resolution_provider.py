from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
import urllib.parse


class BaseURLResolutionProvider(ABC):
    """Abstract provider for safe, controlled URL destination and redirect resolution."""

    @abstractmethod
    def resolve_destination(self, url: str) -> Dict[str, Any]:
        """Resolves the destination of a URL or shortener within configured security policy."""
        pass


class SafeURLResolutionProvider(BaseURLResolutionProvider):
    """
    Security-hardened URL resolution provider.
    
    Default mode: 'disabled' (zero outbound network requests).
    Controlled mode: 'controlled' (for mocked test suites or strictly isolated sandboxes).
    """

    def __init__(self, mode: str = "disabled", mock_redirects: Optional[Dict[str, str]] = None):
        self.mode = mode.lower()  # 'disabled', 'controlled', 'sandbox'
        self.mock_redirects = mock_redirects or {}

    def is_safe_mode(self) -> bool:
        return self.mode in ["disabled", "controlled"]

    def resolve_destination(self, url: str) -> Dict[str, Any]:
        parsed = urllib.parse.urlparse(url)
        hostname = (parsed.hostname or "").lower()

        # In disabled mode, return purely structural evaluation
        if self.mode == "disabled":
            return {
                "initial_url": url,
                "final_url": url,
                "redirect_count": 0,
                "hops": [url],
                "resolved": False,
                "mode": self.mode,
                "note": "Outbound live URL resolution is disabled to prevent threat environment exposure.",
            }

        # In controlled / mocked mode (for unit testing and safe sandboxing)
        if self.mode in ["controlled", "sandbox"]:
            current_url = url
            hops = [current_url]
            redirect_count = 0
            max_hops = 5

            while current_url in self.mock_redirects and redirect_count < max_hops:
                current_url = self.mock_redirects[current_url]
                hops.append(current_url)
                redirect_count += 1

            return {
                "initial_url": url,
                "final_url": current_url,
                "redirect_count": redirect_count,
                "hops": hops,
                "resolved": redirect_count > 0,
                "mode": self.mode,
                "note": "Sandboxed / controlled mock resolution completed.",
            }

        return {
            "initial_url": url,
            "final_url": url,
            "redirect_count": 0,
            "hops": [url],
            "resolved": False,
            "mode": self.mode,
            "note": "Unsupported resolution mode; fallback to safe non-resolving mode.",
        }
