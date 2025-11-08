"""
Port scanner for detecting open ports and services.

Uses Python's socket module for port scanning.
"""
import socket
import asyncio
from typing import List
from urllib.parse import urlparse
from app.scanners.base import BaseScanner, Finding
from app.models.vulnerability import VulnerabilityType, Severity


class PortScanner(BaseScanner):
    """
    Scanner for detecting open ports.
    """

    # Most common ports to scan (quick scan)
    COMMON_PORTS = {
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        25: 'SMTP',
        53: 'DNS',
        80: 'HTTP',
        110: 'POP3',
        143: 'IMAP',
        443: 'HTTPS',
        445: 'SMB',
        3306: 'MySQL',
        3389: 'RDP',
        5432: 'PostgreSQL',
        5900: 'VNC',
        6379: 'Redis',
        8080: 'HTTP-Proxy',
        8443: 'HTTPS-Alt',
        27017: 'MongoDB',
    }

    # Top 100 most commonly used ports for deep scan
    TOP_PORTS = [
        # Well-known ports (1-1023)
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
        # Registered ports (1024-49151)
        1433, 1434, 1521, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888, 9090,
        # Common database ports
        1521, 3050, 5000, 5432, 27017, 27018, 27019, 28017,
        # Common web/app ports
        8000, 8001, 8008, 8081, 8082, 8090, 8180, 8888, 9000, 9001, 9080, 9090,
        # Email ports
        25, 110, 143, 465, 587, 993, 995,
        # File transfer
        20, 21, 22, 69, 115, 989, 990,
        # Remote access
        22, 23, 3389, 5900, 5901, 5902,
        # Database services
        1433, 1434, 3050, 3306, 5000, 5432, 5984, 6379, 7001, 9200, 9300, 27017, 50000,
        # Development/Debug
        3000, 4000, 4443, 5000, 5001, 7000, 8000, 8081, 8181, 9000,
        # Game servers
        25565, 27015, 27016,
        # Proxy/VPN
        1080, 3128, 8080, 8118, 9050,
        # Messaging
        5222, 5269, 5280, 6667, 6697,
        # Monitoring
        161, 162, 10050, 10051,
        # Other services
        179, 389, 636, 1194, 1812, 2049, 2375, 2376, 4369, 5060, 5061, 5672, 6379, 7001, 8009, 8161, 9043, 9200, 9418, 11211, 15672, 50000,
    ]

    def __init__(self, target_url: str, deep_scan: bool = False):
        """
        Initialize the port scanner.

        Args:
            target_url: Target URL to scan
            deep_scan: If True, scan all ports 1-65535; if False, scan common ports only
        """
        super().__init__(target_url)
        self.deep_scan = deep_scan

    async def scan(self) -> List[Finding]:
        """
        Execute port scan.

        Returns:
            List of findings
        """
        self.logger.info(f"Starting port scan for {self.target_url}")

        # Extract hostname from URL
        parsed_url = urlparse(self.target_url)
        hostname = parsed_url.netloc.split(':')[0]

        try:
            # Resolve hostname to IP
            ip_address = socket.gethostbyname(hostname)
            self.logger.info(f"Resolved {hostname} to {ip_address}")

            # Scan common ports
            await self._scan_ports(ip_address, hostname)

        except socket.gaierror:
            self.logger.error(f"Failed to resolve hostname: {hostname}")
        except Exception as e:
            self.logger.error(f"Error during port scan: {str(e)}")

        self.logger.info(f"Port scan completed. Found {self.get_findings_count()} open ports")
        return self.get_findings()

    async def _scan_ports(self, ip_address: str, hostname: str) -> None:
        """
        Scan ports on target.

        Args:
            ip_address: IP address to scan
            hostname: Hostname for reporting
        """
        tasks = []

        if self.deep_scan:
            # Deep scan: scan top 100+ most common ports
            # Remove duplicates and sort
            ports_to_scan = sorted(set(self.TOP_PORTS))
            self.logger.info(f"Deep scan enabled - scanning {len(ports_to_scan)} most common ports")

            for port in ports_to_scan:
                service_name = self.COMMON_PORTS.get(port, f"Port-{port}")
                tasks.append(self._check_port(ip_address, port, service_name, hostname))
        else:
            # Quick scan: only most common ports
            for port, service in self.COMMON_PORTS.items():
                tasks.append(self._check_port(ip_address, port, service, hostname))

        await asyncio.gather(*tasks, return_exceptions=True)

    async def _check_port(self, ip_address: str, port: int, service: str, hostname: str) -> None:
        """
        Check if a port is open.

        Args:
            ip_address: IP address to check
            port: Port number
            service: Service name
            hostname: Hostname for reporting
        """
        try:
            # Create socket connection with timeout
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)  # 0.5 second timeout for faster scanning

            result = sock.connect_ex((ip_address, port))

            if result == 0:
                # Port is open
                severity = self._get_port_severity(port)

                self.add_finding(
                    vuln_type=VulnerabilityType.OPEN_PORT,
                    severity=severity,
                    title=f'Open Port Detected: {port} ({service})',
                    description=(
                        f'Port {port} ({service}) is open on {hostname}. '
                        'Open ports may expose services to potential attacks.'
                    ),
                    affected_url=f'{hostname}:{port}',
                    evidence=f'Port {port} is open and accepting connections',
                    remediation=(
                        f'1. Ensure port {port} ({service}) needs to be publicly accessible\n'
                        '2. Configure firewall rules to restrict access\n'
                        '3. Disable unnecessary services\n'
                        '4. Keep service software up to date\n'
                        '5. Use strong authentication if service is required'
                    ),
                    cwe_id='CWE-16',
                    cvss_score=self._get_port_cvss(port)
                )

            sock.close()

        except Exception as e:
            self.logger.debug(f"Error checking port {port}: {str(e)}")

    def _get_port_severity(self, port: int) -> Severity:
        """
        Determine severity based on port/service.

        Args:
            port: Port number

        Returns:
            Severity level
        """
        # Critical: Databases and remote access
        critical_ports = [3306, 5432, 27017, 3389, 23]
        # High: Potentially dangerous services
        high_ports = [21, 22, 445, 6379, 5900]
        # Medium: Common services
        medium_ports = [25, 110, 143]

        if port in critical_ports:
            return Severity.HIGH  # Databases exposed
        elif port in high_ports:
            return Severity.MEDIUM
        elif port in medium_ports:
            return Severity.LOW
        else:
            return Severity.INFO

    def _get_port_cvss(self, port: int) -> float:
        """
        Get CVSS score based on port.

        Args:
            port: Port number

        Returns:
            CVSS score
        """
        severity = self._get_port_severity(port)

        cvss_map = {
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.3,
            Severity.LOW: 3.1,
            Severity.INFO: 0.0
        }

        return cvss_map.get(severity, 0.0)
