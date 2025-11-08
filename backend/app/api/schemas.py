"""
Pydantic schemas for API request/response validation.
"""
from pydantic import BaseModel, HttpUrl, Field, field_validator
from typing import List, Optional
from datetime import datetime
from enum import Enum


class ScanTypeEnum(str, Enum):
    """Scan type enumeration."""
    QUICK = "quick"
    FULL = "full"


class ScanStatusEnum(str, Enum):
    """Scan status enumeration."""
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class SeverityEnum(str, Enum):
    """Severity enumeration."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Request Schemas

class CreateScanRequest(BaseModel):
    """Request schema for creating a new scan."""
    target_url: str = Field(..., description="Target URL to scan")
    scan_type: ScanTypeEnum = Field(ScanTypeEnum.FULL, description="Type of scan to perform")
    user_id: Optional[str] = Field(None, description="User ID (for multi-user support)")

    @field_validator('target_url')
    @classmethod
    def validate_url(cls, v: str) -> str:
        """Validate and normalize URL."""
        if not v.startswith(('http://', 'https://')):
            v = f'https://{v}'
        return v

    class Config:
        json_schema_extra = {
            "example": {
                "target_url": "https://example.com",
                "scan_type": "full"
            }
        }


# Response Schemas

class VulnerabilityResponse(BaseModel):
    """Response schema for vulnerability details."""
    id: str
    vuln_type: str
    severity: SeverityEnum
    title: str
    description: str
    affected_url: str
    evidence: Optional[str] = None
    remediation: str
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    discovered_at: datetime

    class Config:
        from_attributes = True


class ScanSummaryResponse(BaseModel):
    """Response schema for scan summary."""
    id: str
    target_url: str
    scan_type: ScanTypeEnum
    status: ScanStatusEnum
    risk_score: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    total_vulnerabilities: int
    progress_percentage: float
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    current_scanner: Optional[str] = None
    estimated_time_remaining: Optional[int] = None

    class Config:
        from_attributes = True


class ScanDetailResponse(BaseModel):
    """Response schema for detailed scan information."""
    scan: ScanSummaryResponse
    vulnerabilities: List[VulnerabilityResponse]


class CreateScanResponse(BaseModel):
    """Response schema for scan creation."""
    scan_id: str
    status: ScanStatusEnum
    message: str


class ScanListResponse(BaseModel):
    """Response schema for scan list."""
    scans: List[ScanSummaryResponse]
    total: int
    limit: int
    offset: int


class ErrorResponse(BaseModel):
    """Response schema for errors."""
    detail: str
    error_code: Optional[str] = None
