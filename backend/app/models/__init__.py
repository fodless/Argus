"""Database models for Argus vulnerability scanner."""
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability

__all__ = ["Scan", "Vulnerability"]
