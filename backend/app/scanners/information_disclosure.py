"""
Information Disclosure scanner.

Checks for sensitive information exposure.
"""
import aiohttp
from typing import List
from urllib.parse import urljoin
from app.scanners.base import BaseScanner, Finding
from app.models.vulnerability import VulnerabilityType, Severity


class InformationDisclosureScanner(BaseScanner):
    """
    Scanner for detecting information disclosure vulnerabilities.
    """
    def __init__(self, target_url: str, deep_scan: bool = False):
        """Initialize scanner with optional deep scan mode."""
        super().__init__(target_url)
        self.deep_scan = deep_scan


    # Common sensitive paths to check
    SENSITIVE_PATHS = [
        '.git/config',
        '.git/HEAD',
        '.svn/entries',
        '.env',
        '.env.local',
        '.env.production',
        'config.php',
        'config.yml',
        'web.config',
        'phpinfo.php',
        'info.php',
        'test.php',
        'debug.log',
        'error.log',
        'access.log',
        '.DS_Store',
        'backup.zip',
        'backup.sql',
        'dump.sql',
        'database.sql',
        'db_backup.sql',
        'README.md',
        'INSTALL.txt',
        'LICENSE.txt',
        'composer.json',
        'package.json',
        'yarn.lock',
        'Gemfile',
        'requirements.txt',
        '.htaccess',
        'robots.txt',
        'crossdomain.xml',
    ]

    # Paths that might have directory listing enabled
    DIRECTORY_PATHS = [
        'backup/',
        'backups/',
        'uploads/',
        'images/',
        'img/',
        'files/',
        'docs/',
        'documents/',
        'admin/',
        'test/',
        'tmp/',
        'temp/',
        'logs/',
    ]

    async def scan(self) -> List[Finding]:
        """
        Execute information disclosure scan.

        Returns:
            List of findings
        """
        self.logger.info(f"Starting information disclosure scan for {self.target_url}")

        try:
            async with aiohttp.ClientSession() as session:
                # Check for sensitive files
                await self._check_sensitive_files(session)

                # Check for directory listings
                await self._check_directory_listings(session)

                # Check main page for information leakage
                await self._check_page_content(session)

        except Exception as e:
            self.logger.error(f"Error during information disclosure scan: {str(e)}")

        self.logger.info(f"Information disclosure scan completed. Found {self.get_findings_count()} issues")
        return self.get_findings()

    async def _check_sensitive_files(self, session: aiohttp.ClientSession) -> None:
        """
        Check for publicly accessible sensitive files.

        Args:
            session: aiohttp session
        """
        for path in self.SENSITIVE_PATHS:
            try:
                url = urljoin(self.target_url, path)

                async with session.get(url, timeout=self.timeout, allow_redirects=False) as response:
                    if response.status == 200:
                        content_length = response.headers.get('Content-Length', 0)

                        # Determine severity based on file type
                        severity = self._get_file_severity(path)

                        self.add_finding(
                            vuln_type=VulnerabilityType.INFORMATION_DISCLOSURE,
                            severity=severity,
                            title=f'Sensitive File Exposed: {path}',
                            description=(
                                f'The sensitive file "{path}" is publicly accessible. '
                                'This file may contain configuration details, credentials, '
                                'or other sensitive information.'
                            ),
                            affected_url=url,
                            evidence=f'File is accessible (HTTP 200), Size: {content_length} bytes',
                            remediation=(
                                f'1. Remove or restrict access to {path}\n'
                                '2. Configure web server to block access to sensitive files\n'
                                '3. Use .htaccess or web server configuration to deny access\n'
                                '4. Review all files in webroot for sensitive content'
                            ),
                            cwe_id='CWE-200',
                            cvss_score=self._get_file_cvss(path)
                        )

            except Exception as e:
                self.logger.debug(f"Error checking {path}: {str(e)}")
                continue

    async def _check_directory_listings(self, session: aiohttp.ClientSession) -> None:
        """
        Check for enabled directory listings.

        Args:
            session: aiohttp session
        """
        for path in self.DIRECTORY_PATHS:
            try:
                url = urljoin(self.target_url, path)

                async with session.get(url, timeout=self.timeout) as response:
                    if response.status == 200:
                        text = await response.text()

                        # Check for directory listing indicators
                        dir_listing_indicators = [
                            'Index of /',
                            'Directory Listing',
                            'Parent Directory',
                            '<title>Index of',
                            'Name</th>',  # Table header for file listings
                            'Last modified</th>',
                        ]

                        if any(indicator in text for indicator in dir_listing_indicators):
                            self.add_finding(
                                vuln_type=VulnerabilityType.INFORMATION_DISCLOSURE,
                                severity=Severity.MEDIUM,
                                title=f'Directory Listing Enabled: {path}',
                                description=(
                                    f'Directory listing is enabled for "{path}". '
                                    'This exposes the directory structure and file names to attackers.'
                                ),
                                affected_url=url,
                                evidence='Directory listing page detected',
                                remediation=(
                                    '1. Disable directory browsing in web server configuration\n'
                                    '2. Add index.html or index.php to directories\n'
                                    '3. Configure Options -Indexes in .htaccess (Apache)\n'
                                    '4. Set autoindex off in nginx configuration'
                                ),
                                cwe_id='CWE-548',
                                cvss_score=4.3
                            )

            except Exception as e:
                self.logger.debug(f"Error checking directory {path}: {str(e)}")
                continue

    async def _check_page_content(self, session: aiohttp.ClientSession) -> None:
        """
        Check page content for information leakage.

        Args:
            session: aiohttp session
        """
        try:
            async with session.get(self.target_url, timeout=self.timeout) as response:
                text = await response.text()

                # Check for stack traces
                stack_trace_patterns = [
                    'Exception in',
                    'Stack trace:',
                    'Traceback (most recent call last)',
                    'Fatal error:',
                    'Warning:',
                    'Parse error:',
                    'at line',
                    'on line'
                ]

                for pattern in stack_trace_patterns:
                    if pattern in text:
                        self.add_finding(
                            vuln_type=VulnerabilityType.INFORMATION_DISCLOSURE,
                            severity=Severity.LOW,
                            title='Error Messages and Stack Traces Exposed',
                            description=(
                                'The application exposes detailed error messages or stack traces. '
                                'This information can help attackers understand the application structure.'
                            ),
                            affected_url=self.target_url,
                            evidence=f'Pattern found: {pattern}',
                            remediation=(
                                '1. Disable detailed error messages in production\n'
                                '2. Implement custom error pages\n'
                                '3. Log errors server-side instead of displaying them\n'
                                '4. Set display_errors = Off in PHP (if applicable)'
                            ),
                            cwe_id='CWE-209',
                            cvss_score=2.7
                        )
                        break  # Only report once

                # Check for comments with sensitive info
                if '<!--' in text:
                    # Look for common sensitive patterns in comments
                    sensitive_comment_patterns = [
                        'password',
                        'secret',
                        'key',
                        'token',
                        'api',
                        'TODO',
                        'FIXME',
                        'HACK'
                    ]

                    for pattern in sensitive_comment_patterns:
                        if pattern.lower() in text.lower():
                            self.add_finding(
                                vuln_type=VulnerabilityType.INFORMATION_DISCLOSURE,
                                severity=Severity.LOW,
                                title='Potentially Sensitive Information in HTML Comments',
                                description=(
                                    'HTML comments may contain sensitive information such as '
                                    'TODOs, developer notes, or configuration details.'
                                ),
                                affected_url=self.target_url,
                                evidence='HTML comments detected with potential sensitive keywords',
                                remediation=(
                                    '1. Remove all comments from production code\n'
                                    '2. Use build processes to strip comments\n'
                                    '3. Review comments for sensitive information'
                                ),
                                cwe_id='CWE-615',
                                cvss_score=2.1
                            )
                            break  # Only report once

        except Exception as e:
            self.logger.error(f"Error checking page content: {str(e)}")

    def _get_file_severity(self, path: str) -> Severity:
        """
        Determine severity based on file type.

        Args:
            path: File path

        Returns:
            Severity level
        """
        critical_files = ['.env', '.git/config', 'config.php', 'web.config']
        high_files = ['backup.sql', 'dump.sql', 'database.sql', '.git/HEAD']

        if any(f in path for f in critical_files):
            return Severity.CRITICAL
        elif any(f in path for f in high_files):
            return Severity.HIGH
        else:
            return Severity.MEDIUM

    def _get_file_cvss(self, path: str) -> float:
        """
        Get CVSS score based on file type.

        Args:
            path: File path

        Returns:
            CVSS score
        """
        severity = self._get_file_severity(path)

        cvss_map = {
            Severity.CRITICAL: 9.1,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.3,
            Severity.LOW: 3.1
        }

        return cvss_map.get(severity, 5.0)
