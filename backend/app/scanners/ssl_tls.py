"""
SSL/TLS configuration scanner.

Checks for SSL/TLS security issues including weak protocols, ciphers, and certificate problems.
"""
import ssl
import socket
from typing import List
from datetime import datetime, timedelta
from urllib.parse import urlparse
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from app.scanners.base import BaseScanner, Finding
from app.models.vulnerability import VulnerabilityType, Severity


class SSLTLSScanner(BaseScanner):
    """
    Scanner for detecting SSL/TLS configuration issues.
    """

    async def scan(self) -> List[Finding]:
        """
        Execute SSL/TLS configuration scan.

        Returns:
            List of findings
        """
        self.logger.info(f"Starting SSL/TLS scan for {self.target_url}")

        # Parse URL to get hostname and port
        parsed_url = urlparse(self.target_url)
        hostname = parsed_url.netloc.split(':')[0]
        port = 443  # Default HTTPS port

        # Check if custom port specified
        if ':' in parsed_url.netloc:
            try:
                port = int(parsed_url.netloc.split(':')[1])
            except ValueError:
                port = 443

        # Skip if not HTTPS
        if parsed_url.scheme != 'https':
            self.logger.info(f"Skipping SSL/TLS scan - target is not HTTPS")
            return self.get_findings()

        try:
            # Check certificate
            await self._check_certificate(hostname, port)

            # Check SSL/TLS protocol versions
            await self._check_protocol_versions(hostname, port)

            # Check cipher suites
            await self._check_cipher_suites(hostname, port)

        except Exception as e:
            self.logger.error(f"Error during SSL/TLS scan: {str(e)}")

        self.logger.info(f"SSL/TLS scan completed. Found {self.get_findings_count()} issues")
        return self.get_findings()

    async def _check_certificate(self, hostname: str, port: int) -> None:
        """
        Check SSL certificate for issues.

        Args:
            hostname: Target hostname
            port: Target port
        """
        try:
            # Create SSL context
            context = ssl.create_default_context()

            # Connect and get certificate
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    # Get certificate in DER format
                    cert_der = ssock.getpeercert(binary_form=True)
                    cert_dict = ssock.getpeercert()

                    # Parse certificate
                    cert = x509.load_der_x509_certificate(cert_der, default_backend())

                    # Check expiration
                    self._check_certificate_expiration(cert, hostname)

                    # Check certificate validity
                    self._check_certificate_validity(cert, hostname, cert_dict)

                    # Check subject alternative names
                    self._check_subject_alt_names(cert, hostname)

        except ssl.SSLError as e:
            self.add_finding(
                vuln_type=VulnerabilityType.SSL_TLS_ISSUE,
                severity=Severity.HIGH,
                title='SSL/TLS Connection Error',
                description=f'Failed to establish SSL/TLS connection: {str(e)}',
                affected_url=self.target_url,
                evidence=f'SSL Error: {str(e)}',
                remediation='Ensure valid SSL/TLS certificate is properly configured',
                cwe_id='CWE-295',
                cvss_score=7.4
            )
        except socket.timeout:
            self.logger.warning(f"Connection timeout to {hostname}:{port}")
        except Exception as e:
            self.logger.error(f"Certificate check failed: {str(e)}")

    def _check_certificate_expiration(self, cert: x509.Certificate, hostname: str) -> None:
        """
        Check if certificate is expired or expiring soon.

        Args:
            cert: X.509 certificate
            hostname: Hostname being checked
        """
        not_after = cert.not_valid_after
        now = datetime.utcnow()

        # Check if expired
        if now > not_after:
            self.add_finding(
                vuln_type=VulnerabilityType.SSL_TLS_ISSUE,
                severity=Severity.CRITICAL,
                title='Expired SSL/TLS Certificate',
                description=f'The SSL/TLS certificate for {hostname} has expired.',
                affected_url=self.target_url,
                evidence=f'Certificate expired on: {not_after.strftime("%Y-%m-%d %H:%M:%S")}',
                remediation='Renew the SSL/TLS certificate immediately',
                cwe_id='CWE-298',
                cvss_score=9.1
            )
        # Check if expiring within 30 days
        elif now + timedelta(days=30) > not_after:
            days_remaining = (not_after - now).days
            self.add_finding(
                vuln_type=VulnerabilityType.SSL_TLS_ISSUE,
                severity=Severity.MEDIUM,
                title='SSL/TLS Certificate Expiring Soon',
                description=f'The SSL/TLS certificate will expire in {days_remaining} days.',
                affected_url=self.target_url,
                evidence=f'Certificate expires on: {not_after.strftime("%Y-%m-%d %H:%M:%S")}',
                remediation='Renew the SSL/TLS certificate before it expires',
                cwe_id='CWE-298',
                cvss_score=4.0
            )

    def _check_certificate_validity(self, cert: x509.Certificate, hostname: str, cert_dict: dict) -> None:
        """
        Check certificate validity.

        Args:
            cert: X.509 certificate
            hostname: Hostname being checked
            cert_dict: Certificate dictionary from SSLSocket
        """
        # Check if self-signed
        issuer = cert.issuer
        subject = cert.subject

        if issuer == subject:
            self.add_finding(
                vuln_type=VulnerabilityType.SSL_TLS_ISSUE,
                severity=Severity.HIGH,
                title='Self-Signed SSL/TLS Certificate',
                description='The server is using a self-signed certificate which is not trusted by browsers.',
                affected_url=self.target_url,
                evidence='Certificate issuer matches subject (self-signed)',
                remediation='Obtain a certificate from a trusted Certificate Authority',
                cwe_id='CWE-295',
                cvss_score=6.5
            )

    def _check_subject_alt_names(self, cert: x509.Certificate, hostname: str) -> None:
        """
        Check Subject Alternative Names match hostname.

        Args:
            cert: X.509 certificate
            hostname: Hostname being checked
        """
        try:
            # Get Subject Alternative Name extension
            san_ext = cert.extensions.get_extension_for_oid(
                x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            )
            san_names = san_ext.value.get_values_for_type(x509.DNSName)

            # Check if hostname matches any SAN
            if hostname not in san_names:
                # Check for wildcards
                matches = False
                for san_name in san_names:
                    if san_name.startswith('*.'):
                        domain = san_name[2:]
                        if hostname.endswith(domain):
                            matches = True
                            break

                if not matches:
                    self.add_finding(
                        vuln_type=VulnerabilityType.SSL_TLS_ISSUE,
                        severity=Severity.MEDIUM,
                        title='SSL/TLS Certificate Hostname Mismatch',
                        description=f'The certificate does not include {hostname} in Subject Alternative Names.',
                        affected_url=self.target_url,
                        evidence=f'Certificate SANs: {", ".join(san_names)}',
                        remediation='Ensure the certificate includes all hostnames it will be used for',
                        cwe_id='CWE-297',
                        cvss_score=5.9
                    )

        except x509.ExtensionNotFound:
            # No SAN extension, check common name
            pass

    async def _check_protocol_versions(self, hostname: str, port: int) -> None:
        """
        Check for weak SSL/TLS protocol versions.

        Args:
            hostname: Target hostname
            port: Target port
        """
        # Test for deprecated protocols
        weak_protocols = [
            (ssl.PROTOCOL_SSLv23, 'SSLv2/SSLv3', Severity.CRITICAL, 'SSLv2 and SSLv3 are severely broken and must not be used'),
        ]

        # Try TLS 1.0 and 1.1 (deprecated)
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS)
            context.maximum_version = ssl.TLSVersion.TLSv1_1

            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    version = ssock.version()
                    if version in ['TLSv1', 'TLSv1.1']:
                        self.add_finding(
                            vuln_type=VulnerabilityType.SSL_TLS_ISSUE,
                            severity=Severity.HIGH,
                            title=f'Deprecated TLS Protocol Supported ({version})',
                            description=f'The server supports {version} which is deprecated and considered insecure.',
                            affected_url=self.target_url,
                            evidence=f'Server negotiated {version} connection',
                            remediation='Disable TLS 1.0 and TLS 1.1. Use TLS 1.2 or TLS 1.3 only.',
                            cwe_id='CWE-327',
                            cvss_score=7.5
                        )
        except (ssl.SSLError, socket.error, ConnectionRefusedError):
            # Good - old protocol not supported
            pass
        except Exception as e:
            self.logger.debug(f"Protocol version check error: {str(e)}")

    async def _check_cipher_suites(self, hostname: str, port: int) -> None:
        """
        Check for weak cipher suites.

        Args:
            hostname: Target hostname
            port: Target port
        """
        try:
            context = ssl.create_default_context()

            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cipher = ssock.cipher()

                    if cipher:
                        cipher_name = cipher[0]
                        protocol_version = cipher[1]

                        # Check for weak ciphers
                        weak_cipher_patterns = [
                            'NULL', 'EXPORT', 'DES', 'RC4', 'MD5', 'PSK', 'SRP',
                            'CAMELLIA', 'SEED', 'IDEA', 'RC2'
                        ]

                        for pattern in weak_cipher_patterns:
                            if pattern in cipher_name.upper():
                                self.add_finding(
                                    vuln_type=VulnerabilityType.SSL_TLS_ISSUE,
                                    severity=Severity.HIGH,
                                    title=f'Weak Cipher Suite Supported: {cipher_name}',
                                    description=f'The server supports weak cipher suite {cipher_name}',
                                    affected_url=self.target_url,
                                    evidence=f'Negotiated cipher: {cipher_name} with {protocol_version}',
                                    remediation='Disable weak cipher suites and use strong modern ciphers only',
                                    cwe_id='CWE-327',
                                    cvss_score=7.5
                                )
                                break

        except Exception as e:
            self.logger.debug(f"Cipher suite check error: {str(e)}")
