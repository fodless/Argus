"""
Scan model for storing scan metadata and summary statistics.
"""
from sqlalchemy import Column, String, Integer, DateTime, Enum as SQLEnum
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from datetime import datetime
import uuid
import enum
from app.core.database import Base


class ScanStatus(str, enum.Enum):
    """Scan status enumeration."""
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanType(str, enum.Enum):
    """Scan type enumeration."""
    QUICK = "quick"
    FULL = "full"


class Scan(Base):
    """
    Scan table for storing scan metadata and summary statistics.
    """
    __tablename__ = "scans"

    # Primary key
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Scan configuration
    target_url = Column(String(2048), nullable=False, index=True)
    scan_type = Column(String(20), nullable=False, default="full")
    user_id = Column(String(255), nullable=True, index=True)  # For future multi-user support

    # Scan status
    status = Column(String(20), nullable=False, default="queued", index=True)

    # Progress tracking
    total_checks = Column(Integer, default=0)
    completed_checks = Column(Integer, default=0)
    current_scanner = Column(String(100), nullable=True)
    estimated_seconds_remaining = Column(Integer, nullable=True)

    # Vulnerability counts by severity
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    info_count = Column(Integer, default=0)

    # Risk score (0-100)
    risk_score = Column(Integer, default=0)

    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)

    # Relationships
    vulnerabilities = relationship(
        "Vulnerability",
        back_populates="scan",
        cascade="all, delete-orphan"
    )

    def __repr__(self):
        return f"<Scan {self.id} - {self.target_url} - {self.status}>"

    @property
    def duration_seconds(self):
        """Calculate scan duration in seconds."""
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None

    @property
    def progress_percentage(self):
        """Calculate scan progress as percentage."""
        if self.total_checks == 0:
            return 0
        return round((self.completed_checks / self.total_checks) * 100, 2)

    @property
    def total_vulnerabilities(self):
        """Calculate total number of vulnerabilities found."""
        return (
            self.critical_count +
            self.high_count +
            self.medium_count +
            self.low_count +
            self.info_count
        )
