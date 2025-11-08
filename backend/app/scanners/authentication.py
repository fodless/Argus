"""
Authentication security scanner.

Checks for authentication-related vulnerabilities.
"""
import aiohttp
from typing import List
from urllib.parse import urljoin
from bs4 import BeautifulSoup
from app.scanners.base import BaseScanner, Finding
from app.models.vulnerability import VulnerabilityType, Severity


class AuthenticationScanner(BaseScanner):
    """
    Scanner for detecting authentication vulnerabilities.
    """
    def __init__(self, target_url: str, deep_scan: bool = False):
        """Initialize scanner with optional deep scan mode."""
        super().__init__(target_url)
        self.deep_scan = deep_scan


    # Common default credentials to test
    DEFAULT_CREDENTIALS = [
        ('admin', 'admin'),
        ('admin', 'password'),
        ('admin', ''),
        ('administrator', 'administrator'),
        ('root', 'root'),
        ('root', 'password'),
        ('test', 'test'),
    ]

    async def scan(self) -> List[Finding]:
        """
        Execute authentication security scan.

        Returns:
            List of findings
        """
        self.logger.info(f"Starting authentication scan for {self.target_url}")

        try:
            async with aiohttp.ClientSession() as session:
                # Find login forms
                login_forms = await self._find_login_forms(session)

                # Check for default credentials (limited testing)
                if login_forms:
                    await self._check_default_credentials(session, login_forms)

                # Check for weak session management
                await self._check_session_management(session)

        except Exception as e:
            self.logger.error(f"Error during authentication scan: {str(e)}")

        self.logger.info(f"Authentication scan completed. Found {self.get_findings_count()} issues")
        return self.get_findings()

    async def _find_login_forms(self, session: aiohttp.ClientSession) -> List[dict]:
        """
        Find login forms on the target.

        Args:
            session: aiohttp session

        Returns:
            List of login form dictionaries
        """
        login_forms = []

        try:
            async with session.get(self.target_url, timeout=self.timeout) as response:
                if response.status != 200:
                    return login_forms

                html = await response.text()
                soup = BeautifulSoup(html, 'html.parser')

                # Find forms that look like login forms
                forms = soup.find_all('form')
                for form in forms:
                    # Check for password fields
                    password_fields = form.find_all('input', {'type': 'password'})
                    if password_fields:
                        action = form.get('action', '')
                        action_url = urljoin(self.target_url, action)
                        method = form.get('method', 'post').lower()

                        # Get username field
                        username_field = form.find('input', {'type': ['text', 'email']})

                        if username_field:
                            login_forms.append({
                                'url': action_url,
                                'method': method,
                                'username_field': username_field.get('name', 'username'),
                                'password_field': password_fields[0].get('name', 'password')
                            })

                        self.add_finding(
                            vuln_type=VulnerabilityType.INFORMATION_DISCLOSURE,
                            severity=Severity.INFO,
                            title='Login Form Detected',
                            description='A login form was detected on the target website.',
                            affected_url=action_url,
                            evidence='Form contains password input field',
                            remediation='Ensure proper authentication security measures are implemented',
                            cwe_id='CWE-287',
                            cvss_score=0.0
                        )

        except Exception as e:
            self.logger.error(f"Error finding login forms: {str(e)}")

        return login_forms

    async def _check_default_credentials(self, session: aiohttp.ClientSession, login_forms: List[dict]) -> None:
        """
        Test for default/weak credentials (limited testing for ethical reasons).

        Args:
            session: aiohttp session
            login_forms: List of login forms to test
        """
        # Only test the first 2 credential pairs to avoid account lockouts
        limited_credentials = self.DEFAULT_CREDENTIALS[:2]

        for form in login_forms:
            for username, password in limited_credentials:
                try:
                    data = {
                        form['username_field']: username,
                        form['password_field']: password
                    }

                    if form['method'] == 'post':
                        async with session.post(form['url'], data=data, timeout=self.timeout, allow_redirects=False) as response:
                            # Check for successful login indicators
                            if await self._check_login_success(response):
                                self.add_finding(
                                    vuln_type=VulnerabilityType.WEAK_AUTHENTICATION,
                                    severity=Severity.CRITICAL,
                                    title=f'Default Credentials Accepted: {username}/{password}',
                                    description=(
                                        f'The application accepts default credentials ({username}/{password}). '
                                        'This is a critical security vulnerability.'
                                    ),
                                    affected_url=form['url'],
                                    evidence=f'Login successful with username: {username}, password: {password}',
                                    remediation=(
                                        '1. Change all default credentials immediately\n'
                                        '2. Enforce strong password policies\n'
                                        '3. Implement account lockout mechanisms\n'
                                        '4. Use multi-factor authentication'
                                    ),
                                    cwe_id='CWE-798',
                                    cvss_score=9.8
                                )
                                return  # Stop testing if default creds found

                except Exception as e:
                    self.logger.debug(f"Error testing credentials: {str(e)}")
                    continue

    async def _check_login_success(self, response: aiohttp.ClientResponse) -> bool:
        """
        Check if login was successful based on response.

        Args:
            response: HTTP response

        Returns:
            True if login appears successful
        """
        # Check for redirect (common after successful login)
        if response.status in [301, 302, 303, 307, 308]:
            location = response.headers.get('Location', '')
            # Avoid false positives from redirects to login page
            if 'login' not in location.lower() and 'signin' not in location.lower():
                return True

        # Check for 200 OK without error messages
        if response.status == 200:
            try:
                text = await response.text()
                error_indicators = [
                    'invalid', 'incorrect', 'failed', 'error',
                    'wrong', 'denied', 'unauthorized'
                ]
                # If no error indicators, might be successful
                if not any(indicator in text.lower() for indicator in error_indicators):
                    # Additional check for success indicators
                    success_indicators = ['welcome', 'dashboard', 'logout', 'profile']
                    if any(indicator in text.lower() for indicator in success_indicators):
                        return True
            except Exception:
                pass

        return False

    async def _check_session_management(self, session: aiohttp.ClientSession) -> None:
        """
        Check for weak session management.

        Args:
            session: aiohttp session
        """
        try:
            async with session.get(self.target_url, timeout=self.timeout) as response:
                # Check cookies
                cookies = response.cookies

                for cookie in cookies.values():
                    cookie_name = cookie.key

                    # Check for HttpOnly flag
                    if not cookie.get('httponly', False):
                        self.add_finding(
                            vuln_type=VulnerabilityType.WEAK_AUTHENTICATION,
                            severity=Severity.MEDIUM,
                            title=f'Cookie Without HttpOnly Flag: {cookie_name}',
                            description=(
                                f'The cookie "{cookie_name}" does not have the HttpOnly flag set. '
                                'This makes it accessible to JavaScript and vulnerable to XSS attacks.'
                            ),
                            affected_url=self.target_url,
                            evidence=f'Cookie: {cookie_name}',
                            remediation='Set the HttpOnly flag on all session cookies',
                            cwe_id='CWE-1004',
                            cvss_score=5.3
                        )

                    # Check for Secure flag on HTTPS sites
                    if self.target_url.startswith('https://') and not cookie.get('secure', False):
                        self.add_finding(
                            vuln_type=VulnerabilityType.WEAK_AUTHENTICATION,
                            severity=Severity.MEDIUM,
                            title=f'Cookie Without Secure Flag: {cookie_name}',
                            description=(
                                f'The cookie "{cookie_name}" does not have the Secure flag set. '
                                'This allows it to be transmitted over unencrypted connections.'
                            ),
                            affected_url=self.target_url,
                            evidence=f'Cookie: {cookie_name}',
                            remediation='Set the Secure flag on all cookies for HTTPS sites',
                            cwe_id='CWE-614',
                            cvss_score=5.9
                        )

        except Exception as e:
            self.logger.error(f"Error checking session management: {str(e)}")
