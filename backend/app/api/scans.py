"""
API endpoints for scan management.
"""
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query
from fastapi.responses import Response, StreamingResponse
from sqlalchemy.orm import Session
from typing import List
from io import BytesIO
import uuid
from datetime import datetime

from app.core.database import get_db
from app.models.scan import Scan, ScanStatus, ScanType
from app.models.vulnerability import Vulnerability
from app.api.schemas import (
    CreateScanRequest,
    CreateScanResponse,
    ScanDetailResponse,
    ScanSummaryResponse,
    ScanListResponse,
    VulnerabilityResponse,
    ScanTypeEnum,
    ScanStatusEnum
)
from app.services.scan_orchestrator import ScanOrchestrator, request_cancellation
from app.services.firebase_service import get_firebase_service
from app.services.report_generator import ReportGenerator

# Import scanners
from app.scanners.sql_injection import SQLInjectionScanner
from app.scanners.xss import XSSScanner
from app.scanners.security_headers import SecurityHeadersScanner
from app.scanners.ssl_tls import SSLTLSScanner
from app.scanners.authentication import AuthenticationScanner
from app.scanners.information_disclosure import InformationDisclosureScanner
from app.scanners.port_scanner import PortScanner
from app.scanners.subdomain_enum import SubdomainScanner

import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/scans", tags=["scans"])


async def run_scan_background(scan_id: str, target_url: str, scan_type: ScanType):
    """
    Background task to run a security scan.

    Args:
        scan_id: ID of the scan
        target_url: Target URL to scan
        scan_type: Type of scan to perform
    """
    # Create a new database session for the background task
    from app.core.database import SessionLocal
    db_session = SessionLocal()

    try:
        logger.info(f"Starting background scan {scan_id} for {target_url}")

        # Create orchestrator
        firebase_service = get_firebase_service()
        orchestrator = ScanOrchestrator(db_session, firebase_service)

        # Register scanners based on scan type
        scanners = []

        if scan_type == ScanType.QUICK:
            # Quick scan: Only headers and SSL/TLS
            scanners = [
                SecurityHeadersScanner(target_url),
                SSLTLSScanner(target_url)
            ]
        else:  # FULL scan
            # Full scan: All scanners with deep scanning enabled
            scanners = [
                SecurityHeadersScanner(target_url),
                SSLTLSScanner(target_url),
                SQLInjectionScanner(target_url, deep_scan=True),
                XSSScanner(target_url, deep_scan=True),
                AuthenticationScanner(target_url, deep_scan=True),
                InformationDisclosureScanner(target_url, deep_scan=True),
                PortScanner(target_url, deep_scan=True),
                SubdomainScanner(target_url, deep_scan=True)
            ]

        orchestrator.register_scanners(scanners)

        # Execute scan
        await orchestrator.execute_scan(str(scan_id))

        logger.info(f"Scan {scan_id} completed successfully")

    except Exception as e:
        logger.error(f"Scan {scan_id} failed: {str(e)}", exc_info=True)
    finally:
        # Always close the database session
        db_session.close()


@router.post("", response_model=CreateScanResponse, status_code=201)
async def create_scan(
    request: CreateScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """
    Create and queue a new security scan.

    Args:
        request: Scan creation request
        background_tasks: FastAPI background tasks
        db: Database session

    Returns:
        Scan creation response with scan ID
    """
    try:
        # Create scan record
        # Convert the schema enum to model enum by matching the value
        scan_type_value = request.scan_type.value.lower()

        # Map lowercase string to ScanType enum
        scan_type_map = {
            'quick': ScanType.QUICK,
            'full': ScanType.FULL
        }
        scan_type_enum = scan_type_map.get(scan_type_value, ScanType.FULL)

        logger.info(f"Converting scan_type: {request.scan_type.value} -> {scan_type_value} -> {scan_type_enum.value}")

        scan = Scan(
            id=uuid.uuid4(),
            target_url=request.target_url,
            scan_type=scan_type_enum.value,  # Use .value to get the lowercase string
            user_id=request.user_id,
            status=ScanStatus.QUEUED.value,  # Use .value to get the lowercase string
            created_at=datetime.utcnow()
        )

        db.add(scan)
        db.commit()
        db.refresh(scan)

        logger.info(f"Created scan {scan.id} for {request.target_url}")

        # Add background task to run scan
        background_tasks.add_task(
            run_scan_background,
            str(scan.id),
            request.target_url,
            scan.scan_type
        )

        return CreateScanResponse(
            scan_id=str(scan.id),
            status=ScanStatusEnum(scan.status),
            message="Scan queued successfully"
        )

    except Exception as e:
        logger.error(f"Error creating scan: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to create scan: {str(e)}")


@router.get("", response_model=ScanListResponse)
def list_scans(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    status: ScanStatusEnum = Query(None),
    db: Session = Depends(get_db)
):
    """
    List all scans with pagination.

    Args:
        limit: Maximum number of scans to return
        offset: Number of scans to skip
        status: Filter by scan status (optional)
        db: Database session

    Returns:
        List of scans with pagination info
    """
    try:
        # Build query
        query = db.query(Scan)

        # Apply status filter if provided
        if status:
            query = query.filter(Scan.status == ScanStatus(status.value))

        # Get total count
        total = query.count()

        # Apply pagination and ordering
        scans = query.order_by(Scan.created_at.desc()).offset(offset).limit(limit).all()

        # Convert to response models
        scan_summaries = [
            ScanSummaryResponse(
                id=str(scan.id),
                target_url=scan.target_url,
                scan_type=ScanTypeEnum(scan.scan_type),
                status=ScanStatusEnum(scan.status),
                risk_score=scan.risk_score,
                critical_count=scan.critical_count,
                high_count=scan.high_count,
                medium_count=scan.medium_count,
                low_count=scan.low_count,
                info_count=scan.info_count,
                total_vulnerabilities=scan.total_vulnerabilities,
                progress_percentage=scan.progress_percentage,
                created_at=scan.created_at,
                started_at=scan.started_at,
                completed_at=scan.completed_at,
                duration_seconds=scan.duration_seconds,
                current_scanner=scan.current_scanner,
                estimated_time_remaining=scan.estimated_seconds_remaining
            )
            for scan in scans
        ]

        return ScanListResponse(
            scans=scan_summaries,
            total=total,
            limit=limit,
            offset=offset
        )

    except Exception as e:
        logger.error(f"Error listing scans: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to list scans: {str(e)}")


@router.get("/{scan_id}", response_model=ScanDetailResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    """
    Get detailed scan information including vulnerabilities.

    Args:
        scan_id: ID of the scan
        db: Database session

    Returns:
        Detailed scan information with vulnerabilities
    """
    try:
        # Fetch scan
        scan = db.query(Scan).filter(Scan.id == scan_id).first()

        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

        # Fetch vulnerabilities
        vulnerabilities = db.query(Vulnerability).filter(
            Vulnerability.scan_id == scan_id
        ).order_by(
            Vulnerability.severity,
            Vulnerability.discovered_at.desc()
        ).all()

        # Convert to response models
        scan_summary = ScanSummaryResponse(
            id=str(scan.id),
            target_url=scan.target_url,
            scan_type=ScanTypeEnum(scan.scan_type),
            status=ScanStatusEnum(scan.status),
            risk_score=scan.risk_score,
            critical_count=scan.critical_count,
            high_count=scan.high_count,
            medium_count=scan.medium_count,
            low_count=scan.low_count,
            info_count=scan.info_count,
            total_vulnerabilities=scan.total_vulnerabilities,
            progress_percentage=scan.progress_percentage,
            created_at=scan.created_at,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
            duration_seconds=scan.duration_seconds,
            current_scanner=scan.current_scanner,
            estimated_time_remaining=scan.estimated_seconds_remaining
        )

        vuln_responses = [
            VulnerabilityResponse(
                id=str(vuln.id),
                vuln_type=vuln.vuln_type,
                severity=vuln.severity,
                title=vuln.title,
                description=vuln.description,
                affected_url=vuln.affected_url,
                evidence=vuln.evidence,
                remediation=vuln.remediation,
                cwe_id=vuln.cwe_id,
                cvss_score=float(vuln.cvss_score) if vuln.cvss_score else None,
                discovered_at=vuln.discovered_at
            )
            for vuln in vulnerabilities
        ]

        return ScanDetailResponse(
            scan=scan_summary,
            vulnerabilities=vuln_responses
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting scan {scan_id}: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to get scan: {str(e)}")


@router.post("/{scan_id}/cancel", status_code=200)
def cancel_scan(scan_id: str, db: Session = Depends(get_db)):
    """
    Cancel a running scan.

    Args:
        scan_id: ID of the scan to cancel
        db: Database session

    Returns:
        Success message
    """
    try:
        # Fetch scan
        scan = db.query(Scan).filter(Scan.id == scan_id).first()

        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

        # Check if scan can be cancelled
        if scan.status not in [ScanStatus.QUEUED.value, ScanStatus.RUNNING.value]:
            raise HTTPException(
                status_code=400,
                detail=f"Cannot cancel scan with status: {scan.status}"
            )

        # Request cancellation
        request_cancellation(scan_id)

        # If queued, immediately mark as cancelled
        if scan.status == ScanStatus.QUEUED.value:
            scan.status = ScanStatus.CANCELLED.value
            scan.completed_at = datetime.utcnow()
            db.commit()

        logger.info(f"Cancellation requested for scan {scan_id}")

        return {"message": "Scan cancellation requested", "scan_id": scan_id}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error cancelling scan {scan_id}: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to cancel scan: {str(e)}")


@router.delete("", status_code=204)
def delete_all_scans(db: Session = Depends(get_db)):
    """
    Delete all scans and their vulnerabilities.

    Args:
        db: Database session

    Returns:
        No content (204)
    """
    try:
        # Delete all scans (vulnerabilities will be cascade deleted)
        count = db.query(Scan).delete()
        db.commit()

        logger.info(f"Deleted {count} scans")

        return None

    except Exception as e:
        logger.error(f"Error deleting all scans: {str(e)}", exc_info=True)
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to delete all scans: {str(e)}")


@router.delete("/{scan_id}", status_code=204)
def delete_scan(scan_id: str, db: Session = Depends(get_db)):
    """
    Delete a scan and its vulnerabilities.

    Args:
        scan_id: ID of the scan to delete
        db: Database session

    Returns:
        No content (204)
    """
    try:
        # Fetch scan
        scan = db.query(Scan).filter(Scan.id == scan_id).first()

        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

        # Delete scan (vulnerabilities will be cascade deleted)
        db.delete(scan)
        db.commit()

        logger.info(f"Deleted scan {scan_id}")

        return None

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error deleting scan {scan_id}: {str(e)}", exc_info=True)
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to delete scan: {str(e)}")


@router.get("/{scan_id}/export/pdf")
def export_pdf(scan_id: str, db: Session = Depends(get_db)):
    """
    Export scan results as PDF.

    Args:
        scan_id: ID of the scan
        db: Database session

    Returns:
        PDF file download
    """
    try:
        # Fetch scan and vulnerabilities
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

        vulnerabilities = db.query(Vulnerability).filter(
            Vulnerability.scan_id == scan_id
        ).order_by(Vulnerability.severity).all()

        # Generate PDF
        generator = ReportGenerator(scan, vulnerabilities)
        pdf_buffer = generator.generate_pdf()

        # Return as downloadable file
        filename = f"argus_scan_{scan.target_url.replace('https://', '').replace('http://', '').replace('/', '_')}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"

        return StreamingResponse(
            pdf_buffer,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename={filename}"}
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error exporting PDF for scan {scan_id}: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to export PDF: {str(e)}")


@router.get("/{scan_id}/export/json")
def export_json(scan_id: str, db: Session = Depends(get_db)):
    """
    Export scan results as JSON.

    Args:
        scan_id: ID of the scan
        db: Database session

    Returns:
        JSON file download
    """
    try:
        # Fetch scan and vulnerabilities
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

        vulnerabilities = db.query(Vulnerability).filter(
            Vulnerability.scan_id == scan_id
        ).order_by(Vulnerability.severity).all()

        # Generate JSON
        generator = ReportGenerator(scan, vulnerabilities)
        json_data = generator.generate_json()

        # Return as downloadable file
        filename = f"argus_scan_{scan.target_url.replace('https://', '').replace('http://', '').replace('/', '_')}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"

        return Response(
            content=json_data,
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename={filename}"}
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error exporting JSON for scan {scan_id}: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to export JSON: {str(e)}")


@router.get("/{scan_id}/export/csv")
def export_csv(scan_id: str, db: Session = Depends(get_db)):
    """
    Export scan results as CSV.

    Args:
        scan_id: ID of the scan
        db: Database session

    Returns:
        CSV file download
    """
    try:
        # Fetch scan and vulnerabilities
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

        vulnerabilities = db.query(Vulnerability).filter(
            Vulnerability.scan_id == scan_id
        ).order_by(Vulnerability.severity).all()

        # Generate CSV
        generator = ReportGenerator(scan, vulnerabilities)
        csv_data = generator.generate_csv()

        # Return as downloadable file
        filename = f"argus_scan_{scan.target_url.replace('https://', '').replace('http://', '').replace('/', '_')}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"

        return Response(
            content=csv_data,
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename}"}
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error exporting CSV for scan {scan_id}: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to export CSV: {str(e)}")
