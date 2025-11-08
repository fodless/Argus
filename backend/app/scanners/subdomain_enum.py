"""
Subdomain enumeration scanner.

Discovers subdomains through DNS queries.
"""
import dns.resolver
import asyncio
from typing import List, Set
from urllib.parse import urlparse
from app.scanners.base import BaseScanner, Finding
from app.models.vulnerability import VulnerabilityType, Severity


class SubdomainScanner(BaseScanner):
    """
    Scanner for enumerating subdomains.
    """
    def __init__(self, target_url: str, deep_scan: bool = False):
        """Initialize scanner with optional deep scan mode."""
        super().__init__(target_url)
        self.deep_scan = deep_scan


    # Common subdomain prefixes to check
    COMMON_SUBDOMAINS = [
        'www', 'mail', 'ftp', 'smtp', 'pop', 'imap',
        'admin', 'administrator', 'webmail', 'secure',
        'vpn', 'api', 'dev', 'development', 'test',
        'staging', 'stage', 'prod', 'production',
        'blog', 'forum', 'shop', 'store', 'portal',
        'm', 'mobile', 'app', 'beta', 'alpha',
        'demo', 'support', 'help', 'cdn', 'static',
        'assets', 'images', 'img', 'media', 'files'
    ]

    async def scan(self) -> List[Finding]:
        """
        Execute subdomain enumeration scan.

        Returns:
            List of findings
        """
        self.logger.info(f"Starting subdomain enumeration for {self.target_url}")

        # Extract domain from URL
        parsed_url = urlparse(self.target_url)
        hostname = parsed_url.netloc.split(':')[0]

        # Remove www if present to get base domain
        if hostname.startswith('www.'):
            base_domain = hostname[4:]
        else:
            base_domain = hostname

        try:
            # Find subdomains
            subdomains = await self._enumerate_subdomains(base_domain)

            # Report discovered subdomains
            if subdomains:
                subdomain_list = ', '.join(sorted(subdomains))

                self.add_finding(
                    vuln_type=VulnerabilityType.SUBDOMAIN_FOUND,
                    severity=Severity.INFO,
                    title=f'Subdomains Discovered: {len(subdomains)} found',
                    description=(
                        f'Subdomain enumeration discovered {len(subdomains)} subdomains. '
                        'Each subdomain represents a potential attack surface that should be secured.'
                    ),
                    affected_url=self.target_url,
                    evidence=f'Discovered subdomains: {subdomain_list}',
                    remediation=(
                        '1. Ensure all subdomains are properly secured\n'
                        '2. Remove or disable unused subdomains\n'
                        '3. Apply security patches to all subdomain applications\n'
                        '4. Use wildcard certificates or individual SSL certs\n'
                        '5. Implement consistent security policies across all subdomains'
                    ),
                    cwe_id='CWE-200',
                    cvss_score=0.0
                )

        except Exception as e:
            self.logger.error(f"Error during subdomain enumeration: {str(e)}")

        self.logger.info(f"Subdomain enumeration completed. Found {len(subdomains) if 'subdomains' in locals() else 0} subdomains")
        return self.get_findings()

    async def _enumerate_subdomains(self, base_domain: str) -> Set[str]:
        """
        Enumerate subdomains through DNS queries.

        Args:
            base_domain: Base domain to enumerate

        Returns:
            Set of discovered subdomains
        """
        discovered = set()

        # Create DNS resolver
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2
        resolver.lifetime = 2

        # Test each common subdomain
        tasks = []
        for subdomain in self.COMMON_SUBDOMAINS:
            tasks.append(self._check_subdomain(resolver, subdomain, base_domain, discovered))

        await asyncio.gather(*tasks, return_exceptions=True)

        return discovered

    async def _check_subdomain(self, resolver: dns.resolver.Resolver, subdomain: str, base_domain: str, discovered: Set[str]) -> None:
        """
        Check if a subdomain exists.

        Args:
            resolver: DNS resolver
            subdomain: Subdomain prefix to check
            base_domain: Base domain
            discovered: Set to add discovered subdomains to
        """
        fqdn = f'{subdomain}.{base_domain}'

        try:
            # Try to resolve the subdomain
            answers = resolver.resolve(fqdn, 'A')

            if answers:
                discovered.add(fqdn)
                self.logger.info(f"Discovered subdomain: {fqdn}")

        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
            # Subdomain doesn't exist or no answer
            pass
        except Exception as e:
            self.logger.debug(f"Error checking {fqdn}: {str(e)}")
