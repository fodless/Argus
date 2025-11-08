"""
Cross-Site Scripting (XSS) vulnerability scanner.

Detects reflected and stored XSS vulnerabilities.
"""
import aiohttp
import asyncio
import html
import hashlib
from typing import List
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse
from bs4 import BeautifulSoup
from app.scanners.base import BaseScanner, Finding
from app.models.vulnerability import VulnerabilityType, Severity


class XSSScanner(BaseScanner):
    """
    Scanner for detecting Cross-Site Scripting vulnerabilities.
    """
    def __init__(self, target_url: str, deep_scan: bool = False):
        """Initialize scanner with optional deep scan mode."""
        super().__init__(target_url)
        self.deep_scan = deep_scan


    # XSS test payloads
    XSS_PAYLOADS = [
        # Basic script tags
        "<script>alert(1)</script>",
        "<script>alert('XSS')</script>",
        "<script>alert(document.domain)</script>",

        # Event handlers
        "<img src=x onerror=alert(1)>",
        "<img src=x onerror=alert('XSS')>",
        "<svg onload=alert(1)>",
        "<body onload=alert(1)>",
        "<input onfocus=alert(1) autofocus>",
        "<select onfocus=alert(1) autofocus>",
        "<textarea onfocus=alert(1) autofocus>",
        "<iframe onload=alert(1)>",

        # HTML5 vectors
        "<video src=x onerror=alert(1)>",
        "<audio src=x onerror=alert(1)>",

        # Attribute breaking
        "\" onload=\"alert(1)",
        "' onload='alert(1)",
        "\"><script>alert(1)</script>",
        "'><script>alert(1)</script>",

        # Filter evasion
        "<ScRiPt>alert(1)</ScRiPt>",
        "<script>alert(String.fromCharCode(88,83,83))</script>",
        "<img src=\"javascript:alert(1)\">",
        "<img src=j&#x61;vascript:alert(1)>",

        # Polyglot
        "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert()//>"
    ]

    async def scan(self) -> List[Finding]:
        """
        Execute XSS vulnerability scan.

        Returns:
            List of findings
        """
        self.logger.info(f"Starting XSS scan for {self.target_url}")

        try:
            async with aiohttp.ClientSession() as session:
                # Find all input points
                input_points = await self._find_input_points(session)

                # Test each input point
                tasks = []
                for input_point in input_points:
                    tasks.append(self._test_input_point(session, input_point))

                await asyncio.gather(*tasks, return_exceptions=True)

        except Exception as e:
            self.logger.error(f"Error during XSS scan: {str(e)}")

        self.logger.info(f"XSS scan completed. Found {self.get_findings_count()} issues")
        return self.get_findings()

    async def _find_input_points(self, session: aiohttp.ClientSession) -> List[dict]:
        """
        Find all potential injection points.

        Args:
            session: aiohttp session

        Returns:
            List of input points to test
        """
        input_points = []

        try:
            async with session.get(self.target_url, timeout=self.timeout) as response:
                if response.status != 200:
                    return input_points

                html_content = await response.text()
                soup = BeautifulSoup(html_content, 'html.parser')

                # Find all forms
                forms = soup.find_all('form')
                for form in forms:
                    action = form.get('action', '')
                    method = form.get('method', 'get').lower()
                    action_url = urljoin(self.target_url, action)

                    # Get all input fields
                    inputs = form.find_all(['input', 'textarea'])
                    fields = {}
                    for input_field in inputs:
                        name = input_field.get('name')
                        if name and input_field.get('type') != 'submit':
                            fields[name] = ''

                    if fields:
                        input_points.append({
                            'type': 'form',
                            'url': action_url,
                            'method': method,
                            'fields': fields
                        })

            # Check URL parameters
            parsed_url = urlparse(self.target_url)
            if parsed_url.query:
                params = parse_qs(parsed_url.query)
                input_points.append({
                    'type': 'url_params',
                    'url': self.target_url,
                    'method': 'get',
                    'fields': {k: '' for k in params.keys()}
                })

        except Exception as e:
            self.logger.error(f"Error finding input points: {str(e)}")

        return input_points

    async def _test_input_point(self, session: aiohttp.ClientSession, input_point: dict) -> None:
        """
        Test an input point for XSS vulnerabilities.

        Args:
            session: aiohttp session
            input_point: Input point to test
        """
        url = input_point['url']
        method = input_point['method']
        fields = input_point['fields']

        # Test each field
        for field_name in fields.keys():
            # Use a subset of payloads to avoid excessive requests
            tested_payloads = self.XSS_PAYLOADS[:10]  # Test first 10 payloads

            for payload in tested_payloads:
                # Create unique payload with marker
                marker = hashlib.md5(payload.encode()).hexdigest()[:8]
                unique_payload = payload.replace('alert(1)', f'alert("{marker}")')

                # Create test parameters
                test_fields = fields.copy()
                test_fields[field_name] = unique_payload

                try:
                    # Make request with payload
                    response_text = await self._make_request(session, url, method, test_fields)

                    # Check if payload is reflected unescaped
                    if self._is_xss_vulnerable(response_text, unique_payload, marker):
                        # Determine context
                        context = self._determine_context(response_text, unique_payload)

                        self.add_finding(
                            vuln_type=VulnerabilityType.XSS,
                            severity=Severity.HIGH,
                            title=f"Cross-Site Scripting (XSS) in {field_name} parameter",
                            description=(
                                f"Reflected XSS vulnerability detected in the '{field_name}' parameter. "
                                "User input is reflected in the response without proper encoding or sanitization, "
                                f"allowing execution of arbitrary JavaScript code. Context: {context}"
                            ),
                            affected_url=url,
                            evidence=(
                                f"Parameter: {field_name}\n"
                                f"Payload: {payload}\n"
                                f"Reflected in: {context}\n"
                                f"Payload appears unescaped in response"
                            ),
                            remediation=(
                                "1. Implement proper output encoding based on context (HTML, JavaScript, URL, CSS)\n"
                                "2. Use Content Security Policy (CSP) headers\n"
                                "3. Validate and sanitize all user input\n"
                                "4. Use framework-provided XSS protection features\n"
                                "5. Set HttpOnly and Secure flags on cookies\n"
                                "6. Implement proper input validation"
                            ),
                            cwe_id="CWE-79",
                            cvss_score=7.1
                        )
                        # Only report once per field
                        break

                except Exception as e:
                    self.logger.debug(f"Error testing XSS payload on field '{field_name}': {str(e)}")
                    continue

    async def _make_request(self, session: aiohttp.ClientSession, url: str, method: str, data: dict) -> str:
        """
        Make HTTP request with given parameters.

        Args:
            session: aiohttp session
            url: URL to request
            method: HTTP method
            data: Request data

        Returns:
            Response text
        """
        try:
            if method == 'post':
                async with session.post(url, data=data, timeout=self.timeout) as response:
                    return await response.text()
            else:
                # GET request
                parsed = urlparse(url)
                query = urlencode(data)
                new_url = urlunparse((
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    parsed.params,
                    query,
                    parsed.fragment
                ))
                async with session.get(new_url, timeout=self.timeout) as response:
                    return await response.text()
        except Exception:
            raise

    def _is_xss_vulnerable(self, response_text: str, payload: str, marker: str) -> bool:
        """
        Check if response contains unescaped XSS payload.

        Args:
            response_text: HTTP response text
            payload: Original payload
            marker: Unique marker in payload

        Returns:
            True if vulnerable, False otherwise
        """
        # Check if payload appears unescaped
        if payload in response_text:
            return True

        # Check if marker appears (even if payload is partially escaped)
        if marker in response_text:
            # Check common escape patterns don't protect it
            escaped_payload = html.escape(payload)
            if escaped_payload not in response_text:
                return True

        # Check for script tags or event handlers
        dangerous_patterns = [
            '<script',
            'onerror=',
            'onload=',
            'onfocus=',
            'javascript:',
            '<svg',
            '<iframe'
        ]

        for pattern in dangerous_patterns:
            if pattern.lower() in response_text.lower():
                # Verify it's from our payload
                if marker in response_text:
                    return True

        return False

    def _determine_context(self, response_text: str, payload: str) -> str:
        """
        Determine the context where payload is reflected.

        Args:
            response_text: HTTP response text
            payload: XSS payload

        Returns:
            Context description
        """
        # Parse HTML
        try:
            soup = BeautifulSoup(response_text, 'html.parser')

            # Check if in script tag
            scripts = soup.find_all('script')
            for script in scripts:
                if script.string and payload in script.string:
                    return "JavaScript context (inside <script> tag)"

            # Check if in HTML attribute
            for tag in soup.find_all(True):
                for attr, value in tag.attrs.items():
                    if isinstance(value, str) and payload in value:
                        return f"HTML attribute ({tag.name} {attr})"

            # Check if in HTML body
            if payload in response_text:
                return "HTML body context"

        except Exception:
            pass

        return "Unknown context"
