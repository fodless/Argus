"""
Base scanner abstract class that all vulnerability scanners inherit from.
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime
from app.models.vulnerability import Severity, VulnerabilityType
import logging

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    """
    Represents a single vulnerability finding.
    """
    vuln_type: VulnerabilityType
    severity: Severity
    title: str
    description: str
    affected_url: str
    evidence: Optional[str] = None
    remediation: str = ""
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary format."""
        return {
            "vuln_type": self.vuln_type.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "affected_url": self.affected_url,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe_id": self.cwe_id,
            "cvss_score": float(self.cvss_score) if self.cvss_score else None,
            "discovered_at": datetime.utcnow().isoformat()
        }


class BaseScanner(ABC):
    """
    Abstract base class for all vulnerability scanners.

    All scanners must inherit from this class and implement the scan() method.
    """

    def __init__(self, target_url: str, timeout: int = 30):
        """
        Initialize the scanner.

        Args:
            target_url: The URL to scan
            timeout: Request timeout in seconds
        """
        self.target_url = target_url.rstrip('/')
        self.timeout = timeout
        self.findings: List[Finding] = []
        self.logger = logging.getLogger(self.__class__.__name__)

    @abstractmethod
    async def scan(self) -> List[Finding]:
        """
        Execute the vulnerability scan.

        Returns:
            List of Finding objects representing discovered vulnerabilities
        """
        pass

    def add_finding(
        self,
        vuln_type: VulnerabilityType,
        severity: Severity,
        title: str,
        description: str,
        affected_url: str,
        evidence: Optional[str] = None,
        remediation: str = "",
        cwe_id: Optional[str] = None,
        cvss_score: Optional[float] = None
    ) -> None:
        """
        Add a vulnerability finding to the results.

        Args:
            vuln_type: Type of vulnerability
            severity: Severity level
            title: Short title describing the vulnerability
            description: Detailed description
            affected_url: URL where vulnerability was found
            evidence: Proof of vulnerability (payload, response, etc.)
            remediation: Instructions on how to fix
            cwe_id: Common Weakness Enumeration identifier
            cvss_score: CVSS score (0.0 - 10.0)
        """
        finding = Finding(
            vuln_type=vuln_type,
            severity=severity,
            title=title,
            description=description,
            affected_url=affected_url,
            evidence=evidence,
            remediation=remediation,
            cwe_id=cwe_id,
            cvss_score=cvss_score
        )
        self.findings.append(finding)
        self.logger.info(f"Found {severity.value} vulnerability: {title} at {affected_url}")

    def get_findings(self) -> List[Finding]:
        """
        Get all findings discovered during the scan.

        Returns:
            List of Finding objects
        """
        return self.findings

    def get_findings_count(self) -> int:
        """
        Get the total number of findings.

        Returns:
            Number of findings
        """
        return len(self.findings)

    def get_findings_by_severity(self, severity: Severity) -> List[Finding]:
        """
        Get findings filtered by severity level.

        Args:
            severity: Severity level to filter by

        Returns:
            List of findings with the specified severity
        """
        return [f for f in self.findings if f.severity == severity]

    def clear_findings(self) -> None:
        """Clear all findings."""
        self.findings = []

    @property
    def name(self) -> str:
        """Get the scanner name."""
        return self.__class__.__name__

    def _normalize_url(self, url: str) -> str:
        """
        Normalize a URL by ensuring it has a scheme.

        Args:
            url: URL to normalize

        Returns:
            Normalized URL with scheme
        """
        if not url.startswith(('http://', 'https://')):
            # Default to https if no scheme provided
            return f'https://{url}'
        return url

    def _extract_domain(self, url: str) -> str:
        """
        Extract domain from URL.

        Args:
            url: Full URL

        Returns:
            Domain name
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        return parsed.netloc or parsed.path

    def _is_valid_url(self, url: str) -> bool:
        """
        Check if a URL is valid.

        Args:
            url: URL to validate

        Returns:
            True if valid, False otherwise
        """
        from urllib.parse import urlparse
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc])
        except Exception:
            return False
