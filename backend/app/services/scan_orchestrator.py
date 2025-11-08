"""
Scan orchestrator service for coordinating multiple vulnerability scanners.
"""
import asyncio
from typing import List, Dict, Any, Optional, Set
from datetime import datetime
from sqlalchemy.orm import Session
from app.models.scan import Scan, ScanStatus, ScanType
from app.models.vulnerability import Vulnerability, Severity
from app.scanners.base import BaseScanner, Finding
import logging

logger = logging.getLogger(__name__)

# Global set to track cancelled scan IDs (in-memory for simplicity)
_cancelled_scans: Set[str] = set()


def request_cancellation(scan_id: str) -> None:
    """Request cancellation of a scan."""
    _cancelled_scans.add(scan_id)
    logger.info(f"Cancellation requested for scan {scan_id}")


def clear_cancellation(scan_id: str) -> None:
    """Clear cancellation flag for a scan."""
    _cancelled_scans.discard(scan_id)


def is_cancelled(scan_id: str) -> bool:
    """Check if a scan has been cancelled."""
    return scan_id in _cancelled_scans


class ScanOrchestrator:
    """
    Orchestrates multiple vulnerability scanners and manages scan execution.
    """

    def __init__(self, db: Session, firebase_service: Optional[Any] = None):
        """
        Initialize the scan orchestrator.

        Args:
            db: Database session
            firebase_service: Firebase service for real-time updates (optional)
        """
        self.db = db
        self.firebase = firebase_service
        self.scanners: List[BaseScanner] = []

    def register_scanner(self, scanner: BaseScanner) -> None:
        """
        Register a scanner to be executed during the scan.

        Args:
            scanner: Scanner instance to register
        """
        self.scanners.append(scanner)
        logger.info(f"Registered scanner: {scanner.name}")

    def register_scanners(self, scanners: List[BaseScanner]) -> None:
        """
        Register multiple scanners.

        Args:
            scanners: List of scanner instances
        """
        for scanner in scanners:
            self.register_scanner(scanner)

    async def execute_scan(self, scan_id: str) -> Dict[str, Any]:
        """
        Execute a complete security scan.

        Args:
            scan_id: ID of the scan to execute

        Returns:
            Dictionary with scan results summary
        """
        # Fetch scan from database
        scan = self.db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise ValueError(f"Scan {scan_id} not found")

        logger.info(f"Starting scan {scan_id} for {scan.target_url}")

        try:
            # Update scan status to running
            scan.status = ScanStatus.RUNNING
            scan.started_at = datetime.utcnow()
            scan.total_checks = len(self.scanners)
            scan.completed_checks = 0
            self.db.commit()

            # Send initial progress update
            await self._update_progress(scan)

            # Execute all scanners
            all_findings: List[Finding] = []
            scanner_times = []  # Track time for each scanner to calculate ETA

            for idx, scanner in enumerate(self.scanners, 1):
                # Check for cancellation before each scanner
                if is_cancelled(scan_id):
                    logger.info(f"Scan {scan_id} cancelled by user")
                    scan.status = ScanStatus.CANCELLED
                    scan.completed_at = datetime.utcnow()
                    scan.current_scanner = None
                    scan.estimated_seconds_remaining = None
                    self.db.commit()
                    await self._update_progress(scan)
                    clear_cancellation(scan_id)  # Clean up
                    return {
                        "scan_id": str(scan.id),
                        "status": scan.status,
                        "findings_count": len(all_findings),
                        "risk_score": scan.risk_score,
                        "duration_seconds": scan.duration_seconds
                    }

                scanner_start = datetime.utcnow()

                # Update current scanner being executed
                scan.current_scanner = scanner.name

                # Calculate ETA based on average time per scanner
                if scanner_times:
                    avg_time_per_scanner = sum(scanner_times) / len(scanner_times)
                    remaining_scanners = len(self.scanners) - idx + 1
                    scan.estimated_seconds_remaining = int(avg_time_per_scanner * remaining_scanners)
                else:
                    # First scanner, estimate ~30 seconds per scanner
                    scan.estimated_seconds_remaining = 30 * (len(self.scanners) - idx + 1)

                self.db.commit()
                await self._update_progress(scan)

                logger.info(f"Running scanner {idx}/{len(self.scanners)}: {scanner.name}")

                try:
                    # Run the scanner
                    findings = await scanner.scan()
                    all_findings.extend(findings)

                    logger.info(f"Scanner {scanner.name} found {len(findings)} issues")

                    # Update vulnerability counts incrementally
                    for finding in findings:
                        if finding.severity == Severity.CRITICAL:
                            scan.critical_count += 1
                        elif finding.severity == Severity.HIGH:
                            scan.high_count += 1
                        elif finding.severity == Severity.MEDIUM:
                            scan.medium_count += 1
                        elif finding.severity == Severity.LOW:
                            scan.low_count += 1
                        elif finding.severity == Severity.INFO:
                            scan.info_count += 1

                except Exception as e:
                    logger.error(f"Scanner {scanner.name} failed: {str(e)}", exc_info=True)

                finally:
                    # Track scanner execution time
                    scanner_end = datetime.utcnow()
                    scanner_duration = (scanner_end - scanner_start).total_seconds()
                    scanner_times.append(scanner_duration)

                    # Update progress
                    scan.completed_checks = idx
                    self.db.commit()
                    await self._update_progress(scan)

            # Store findings in database
            await self._store_findings(scan, all_findings)

            # Calculate risk score
            risk_score = self._calculate_risk_score(scan)
            scan.risk_score = risk_score

            # Mark scan as completed
            scan.status = ScanStatus.COMPLETED
            scan.completed_at = datetime.utcnow()
            scan.current_scanner = None
            scan.estimated_seconds_remaining = None
            self.db.commit()

            # Clean up cancellation flag if any
            clear_cancellation(scan_id)

            # Send final progress update
            await self._update_progress(scan)

            logger.info(f"Scan {scan_id} completed. Risk score: {risk_score}")

            return {
                "scan_id": str(scan.id),
                "status": scan.status,
                "findings_count": len(all_findings),
                "risk_score": risk_score,
                "duration_seconds": scan.duration_seconds
            }

        except Exception as e:
            logger.error(f"Scan {scan_id} failed: {str(e)}", exc_info=True)

            # Mark scan as failed
            scan.status = ScanStatus.FAILED
            scan.completed_at = datetime.utcnow()
            self.db.commit()

            # Send failure update
            await self._update_progress(scan)

            raise

    async def _store_findings(self, scan: Scan, findings: List[Finding]) -> None:
        """
        Store vulnerability findings in the database.

        Args:
            scan: Scan object
            findings: List of findings to store
        """
        # Count vulnerabilities by severity
        severity_counts = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 0,
            Severity.MEDIUM: 0,
            Severity.LOW: 0,
            Severity.INFO: 0
        }

        for finding in findings:
            # Create vulnerability record
            vulnerability = Vulnerability(
                scan_id=scan.id,
                vuln_type=finding.vuln_type.value,
                severity=finding.severity.value,
                title=finding.title,
                description=finding.description,
                affected_url=finding.affected_url,
                evidence=finding.evidence,
                remediation=finding.remediation,
                cwe_id=finding.cwe_id,
                cvss_score=finding.cvss_score,
                discovered_at=datetime.utcnow()
            )
            self.db.add(vulnerability)

            # Update severity counts
            severity_counts[finding.severity] += 1

        # Update scan counts
        scan.critical_count = severity_counts[Severity.CRITICAL]
        scan.high_count = severity_counts[Severity.HIGH]
        scan.medium_count = severity_counts[Severity.MEDIUM]
        scan.low_count = severity_counts[Severity.LOW]
        scan.info_count = severity_counts[Severity.INFO]

        self.db.commit()

        logger.info(f"Stored {len(findings)} findings for scan {scan.id}")

    def _calculate_risk_score(self, scan: Scan) -> int:
        """
        Calculate overall risk score based on vulnerability counts.

        Formula: min(100, Critical*25 + High*15 + Medium*8 + Low*3)

        Args:
            scan: Scan object with vulnerability counts

        Returns:
            Risk score (0-100)
        """
        score = (
            scan.critical_count * 25 +
            scan.high_count * 15 +
            scan.medium_count * 8 +
            scan.low_count * 3
        )

        # Cap at 100
        return min(100, score)

    async def _update_progress(self, scan: Scan) -> None:
        """
        Send real-time progress update to Firebase.

        Args:
            scan: Scan object with current progress
        """
        if not self.firebase:
            return

        try:
            progress_data = {
                "scan_id": str(scan.id),
                "status": scan.status.value,
                "progress_percentage": scan.progress_percentage,
                "completed_checks": scan.completed_checks,
                "total_checks": scan.total_checks,
                "critical_count": scan.critical_count,
                "high_count": scan.high_count,
                "medium_count": scan.medium_count,
                "low_count": scan.low_count,
                "info_count": scan.info_count,
                "risk_score": scan.risk_score,
                "updated_at": datetime.utcnow().isoformat()
            }

            # Update Firebase (implementation will be added when Firebase is integrated)
            # await self.firebase.update_scan_progress(str(scan.id), progress_data)

            logger.debug(f"Progress update sent for scan {scan.id}")

        except Exception as e:
            logger.error(f"Failed to send progress update: {str(e)}")

    def get_scanners_for_scan_type(self, scan_type: ScanType, target_url: str) -> List[BaseScanner]:
        """
        Get the appropriate scanners based on scan type.

        Args:
            scan_type: Type of scan to perform
            target_url: Target URL to scan

        Returns:
            List of scanner instances
        """
        # Import scanners here to avoid circular imports
        from app.scanners.security_headers import SecurityHeadersScanner
        from app.scanners.ssl_tls import SSLTLSScanner
        # Additional scanners will be imported as they're implemented

        scanners = []

        if scan_type == ScanType.QUICK:
            # Quick scan: Only security headers and SSL/TLS
            scanners = [
                SecurityHeadersScanner(target_url),
                SSLTLSScanner(target_url)
            ]

        elif scan_type == ScanType.FULL:
            # Full scan: All available scanners
            scanners = [
                SecurityHeadersScanner(target_url),
                SSLTLSScanner(target_url),
                # SQLInjectionScanner(target_url),
                # XSSScanner(target_url),
                # AuthenticationScanner(target_url),
                # InformationDisclosureScanner(target_url),
                # PortScanner(target_url),
                # SubdomainScanner(target_url)
            ]

        elif scan_type == ScanType.CUSTOM:
            # Custom scan: User-selected scanners (to be implemented)
            scanners = [
                SecurityHeadersScanner(target_url),
                SSLTLSScanner(target_url)
            ]

        return scanners
