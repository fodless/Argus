"""
Security Headers scanner.

Checks for missing or misconfigured HTTP security headers.
"""
import aiohttp
from typing import List, Dict, Any
from app.scanners.base import BaseScanner, Finding
from app.models.vulnerability import VulnerabilityType, Severity


class SecurityHeadersScanner(BaseScanner):
    """
    Scanner for detecting missing or misconfigured security headers.
    """

    # Security headers to check
    SECURITY_HEADERS = {
        'Strict-Transport-Security': {
            'severity': Severity.HIGH,
            'title': 'Missing Strict-Transport-Security (HSTS) Header',
            'description': (
                'The Strict-Transport-Security (HSTS) header is missing. This header forces browsers '
                'to use HTTPS connections and prevents protocol downgrade attacks and cookie hijacking.'
            ),
            'remediation': (
                'Add the Strict-Transport-Security header to all HTTPS responses:\n'
                'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'
            ),
            'cwe_id': 'CWE-311',
            'cvss_score': 5.9
        },
        'Content-Security-Policy': {
            'severity': Severity.HIGH,
            'title': 'Missing Content-Security-Policy (CSP) Header',
            'description': (
                'The Content-Security-Policy header is missing. CSP helps prevent XSS attacks by '
                'controlling which resources the browser is allowed to load for a given page.'
            ),
            'remediation': (
                'Implement a Content-Security-Policy header:\n'
                "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "object-src 'none'; base-uri 'self'"
            ),
            'cwe_id': 'CWE-693',
            'cvss_score': 6.1
        },
        'X-Frame-Options': {
            'severity': Severity.MEDIUM,
            'title': 'Missing X-Frame-Options Header',
            'description': (
                'The X-Frame-Options header is missing. This header prevents clickjacking attacks by '
                'controlling whether the site can be framed by other sites.'
            ),
            'remediation': (
                'Add the X-Frame-Options header:\n'
                'X-Frame-Options: DENY\n'
                'Or use CSP frame-ancestors directive as a modern alternative.'
            ),
            'cwe_id': 'CWE-1021',
            'cvss_score': 4.3
        },
        'X-Content-Type-Options': {
            'severity': Severity.MEDIUM,
            'title': 'Missing X-Content-Type-Options Header',
            'description': (
                'The X-Content-Type-Options header is missing. This header prevents browsers from '
                'MIME-sniffing a response away from the declared content-type.'
            ),
            'remediation': (
                'Add the X-Content-Type-Options header:\n'
                'X-Content-Type-Options: nosniff'
            ),
            'cwe_id': 'CWE-693',
            'cvss_score': 3.7
        },
        'Referrer-Policy': {
            'severity': Severity.LOW,
            'title': 'Missing Referrer-Policy Header',
            'description': (
                'The Referrer-Policy header is missing. This header controls how much referrer '
                'information should be included with requests.'
            ),
            'remediation': (
                'Add the Referrer-Policy header:\n'
                'Referrer-Policy: strict-origin-when-cross-origin'
            ),
            'cwe_id': 'CWE-200',
            'cvss_score': 3.1
        },
        'Permissions-Policy': {
            'severity': Severity.LOW,
            'title': 'Missing Permissions-Policy Header',
            'description': (
                'The Permissions-Policy header is missing. This header allows you to control which '
                'browser features and APIs can be used in the browser.'
            ),
            'remediation': (
                'Add the Permissions-Policy header to restrict dangerous features:\n'
                'Permissions-Policy: geolocation=(), microphone=(), camera=()'
            ),
            'cwe_id': 'CWE-16',
            'cvss_score': 2.6
        },
        'Cross-Origin-Opener-Policy': {
            'severity': Severity.LOW,
            'title': 'Missing Cross-Origin-Opener-Policy Header',
            'description': (
                'The Cross-Origin-Opener-Policy (COOP) header is missing. This header allows you to '
                'ensure a top-level document does not share a browsing context group with cross-origin documents.'
            ),
            'remediation': (
                'Add the Cross-Origin-Opener-Policy header:\n'
                'Cross-Origin-Opener-Policy: same-origin'
            ),
            'cwe_id': 'CWE-16',
            'cvss_score': 2.3
        },
        'Cross-Origin-Resource-Policy': {
            'severity': Severity.LOW,
            'title': 'Missing Cross-Origin-Resource-Policy Header',
            'description': (
                'The Cross-Origin-Resource-Policy (CORP) header is missing. This header conveys '
                'a desire that the browser blocks no-cors cross-origin/cross-site requests to the resource.'
            ),
            'remediation': (
                'Add the Cross-Origin-Resource-Policy header:\n'
                'Cross-Origin-Resource-Policy: same-origin'
            ),
            'cwe_id': 'CWE-16',
            'cvss_score': 2.3
        }
    }

    # Deprecated but still commonly checked headers
    DEPRECATED_HEADERS = {
        'X-XSS-Protection': {
            'severity': Severity.INFO,
            'title': 'Missing X-XSS-Protection Header (Deprecated)',
            'description': (
                'The X-XSS-Protection header is missing. While deprecated, it may provide '
                'limited protection on older browsers. Modern browsers should use CSP instead.'
            ),
            'remediation': (
                'For legacy browser support, add:\n'
                'X-XSS-Protection: 1; mode=block\n'
                'However, focus on implementing a strong Content-Security-Policy instead.'
            ),
            'cwe_id': 'CWE-79',
            'cvss_score': 1.0
        }
    }

    async def scan(self) -> List[Finding]:
        """
        Execute security headers scan.

        Returns:
            List of findings
        """
        self.logger.info(f"Starting security headers scan for {self.target_url}")

        try:
            async with aiohttp.ClientSession() as session:
                # Make request to get headers
                async with session.get(self.target_url, timeout=self.timeout, allow_redirects=True) as response:
                    headers = response.headers

                    # Check for missing security headers
                    for header_name, header_info in self.SECURITY_HEADERS.items():
                        if header_name not in headers:
                            self.add_finding(
                                vuln_type=VulnerabilityType.MISSING_HEADER,
                                severity=header_info['severity'],
                                title=header_info['title'],
                                description=header_info['description'],
                                affected_url=self.target_url,
                                evidence=f"Header '{header_name}' is not present in the response",
                                remediation=header_info['remediation'],
                                cwe_id=header_info['cwe_id'],
                                cvss_score=header_info['cvss_score']
                            )
                        else:
                            # Header exists, validate its value
                            self._validate_header(header_name, headers[header_name])

                    # Check deprecated headers for informational purposes
                    for header_name, header_info in self.DEPRECATED_HEADERS.items():
                        if header_name not in headers:
                            self.add_finding(
                                vuln_type=VulnerabilityType.MISSING_HEADER,
                                severity=header_info['severity'],
                                title=header_info['title'],
                                description=header_info['description'],
                                affected_url=self.target_url,
                                evidence=f"Header '{header_name}' is not present",
                                remediation=header_info['remediation'],
                                cwe_id=header_info['cwe_id'],
                                cvss_score=header_info['cvss_score']
                            )

                    # Check for information disclosure in headers
                    self._check_information_disclosure(headers)

        except Exception as e:
            self.logger.error(f"Error during security headers scan: {str(e)}")

        self.logger.info(f"Security headers scan completed. Found {self.get_findings_count()} issues")
        return self.get_findings()

    def _validate_header(self, header_name: str, header_value: str) -> None:
        """
        Validate security header values for misconfigurations.

        Args:
            header_name: Name of the header
            header_value: Value of the header
        """
        if header_name == 'Strict-Transport-Security':
            # Check HSTS max-age
            if 'max-age' not in header_value.lower():
                self.add_finding(
                    vuln_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                    severity=Severity.MEDIUM,
                    title='HSTS Header Missing max-age Directive',
                    description='The HSTS header is present but missing the required max-age directive.',
                    affected_url=self.target_url,
                    evidence=f'HSTS header value: {header_value}',
                    remediation='Include max-age directive: Strict-Transport-Security: max-age=31536000',
                    cwe_id='CWE-16',
                    cvss_score=4.3
                )

        elif header_name == 'Content-Security-Policy':
            # Check for unsafe-inline and unsafe-eval
            if "'unsafe-inline'" in header_value or "'unsafe-eval'" in header_value:
                self.add_finding(
                    vuln_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                    severity=Severity.MEDIUM,
                    title='Weak Content-Security-Policy Configuration',
                    description=(
                        'The CSP header contains unsafe-inline or unsafe-eval directives, '
                        'which significantly reduce the protection against XSS attacks.'
                    ),
                    affected_url=self.target_url,
                    evidence=f'CSP header value: {header_value}',
                    remediation='Remove unsafe-inline and unsafe-eval directives. Use nonces or hashes instead.',
                    cwe_id='CWE-693',
                    cvss_score=5.3
                )

        elif header_name == 'X-Frame-Options':
            # Check for weak values
            if header_value.upper() not in ['DENY', 'SAMEORIGIN']:
                self.add_finding(
                    vuln_type=VulnerabilityType.SECURITY_MISCONFIGURATION,
                    severity=Severity.MEDIUM,
                    title='Weak X-Frame-Options Configuration',
                    description='The X-Frame-Options header has a weak or invalid value.',
                    affected_url=self.target_url,
                    evidence=f'X-Frame-Options value: {header_value}',
                    remediation='Set X-Frame-Options to DENY or SAMEORIGIN',
                    cwe_id='CWE-1021',
                    cvss_score=4.3
                )

    def _check_information_disclosure(self, headers: Dict[str, Any]) -> None:
        """
        Check for information disclosure in headers.

        Args:
            headers: HTTP response headers
        """
        # Check for Server header disclosure
        if 'Server' in headers:
            server_value = headers['Server']
            # Check if version numbers are disclosed
            if any(char.isdigit() for char in server_value):
                self.add_finding(
                    vuln_type=VulnerabilityType.INFORMATION_DISCLOSURE,
                    severity=Severity.LOW,
                    title='Server Version Information Disclosure',
                    description=(
                        'The Server header discloses version information about the web server. '
                        'This information can help attackers identify known vulnerabilities.'
                    ),
                    affected_url=self.target_url,
                    evidence=f'Server header: {server_value}',
                    remediation='Configure the web server to hide version information in the Server header.',
                    cwe_id='CWE-200',
                    cvss_score=2.7
                )

        # Check for X-Powered-By header
        if 'X-Powered-By' in headers:
            self.add_finding(
                vuln_type=VulnerabilityType.INFORMATION_DISCLOSURE,
                severity=Severity.LOW,
                title='Technology Stack Disclosure via X-Powered-By Header',
                description=(
                    'The X-Powered-By header discloses technology stack information. '
                    'Attackers can use this to identify potential vulnerabilities.'
                ),
                affected_url=self.target_url,
                evidence=f"X-Powered-By header: {headers['X-Powered-By']}",
                remediation='Remove or disable the X-Powered-By header in your web server/framework configuration.',
                cwe_id='CWE-200',
                cvss_score=2.6
                )
