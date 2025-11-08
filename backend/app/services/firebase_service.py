"""
Firebase service for real-time scan progress updates.
"""
import firebase_admin
from firebase_admin import credentials, firestore
from typing import Dict, Any, Optional
from app.core.config import settings
import logging
import json

logger = logging.getLogger(__name__)


class FirebaseService:
    """
    Service for interacting with Firebase Firestore for real-time updates.
    """

    def __init__(self):
        """Initialize Firebase service."""
        self.db: Optional[firestore.Client] = None
        self._initialize_firebase()

    def _initialize_firebase(self) -> None:
        """
        Initialize Firebase Admin SDK.
        """
        try:
            # Check if credentials are configured
            if not settings.firebase_credentials_dict or not settings.firebase_credentials_dict.get('project_id'):
                logger.warning("Firebase credentials not configured. Real-time updates disabled.")
                return

            # Initialize Firebase app if not already initialized
            if not firebase_admin._apps:
                cred = credentials.Certificate(settings.firebase_credentials_dict)
                firebase_admin.initialize_app(cred)
                logger.info("Firebase Admin SDK initialized successfully")

            # Get Firestore client
            self.db = firestore.client()
            logger.info("Firestore client initialized")

        except Exception as e:
            logger.error(f"Failed to initialize Firebase: {str(e)}")
            self.db = None

    async def update_scan_progress(self, scan_id: str, progress_data: Dict[str, Any]) -> bool:
        """
        Update scan progress in Firestore.

        Args:
            scan_id: ID of the scan
            progress_data: Dictionary containing progress information

        Returns:
            True if update was successful, False otherwise
        """
        if not self.db:
            logger.warning("Firebase not initialized. Skipping progress update.")
            return False

        try:
            # Reference to the scan document
            scan_ref = self.db.collection('scans').document(scan_id)

            # Update the document
            scan_ref.set(progress_data, merge=True)

            logger.debug(f"Updated progress for scan {scan_id}")
            return True

        except Exception as e:
            logger.error(f"Failed to update scan progress: {str(e)}")
            return False

    async def create_scan_document(self, scan_id: str, scan_data: Dict[str, Any]) -> bool:
        """
        Create initial scan document in Firestore.

        Args:
            scan_id: ID of the scan
            scan_data: Initial scan data

        Returns:
            True if creation was successful, False otherwise
        """
        if not self.db:
            return False

        try:
            scan_ref = self.db.collection('scans').document(scan_id)
            scan_ref.set(scan_data)

            logger.info(f"Created scan document for {scan_id}")
            return True

        except Exception as e:
            logger.error(f"Failed to create scan document: {str(e)}")
            return False

    async def delete_scan_document(self, scan_id: str) -> bool:
        """
        Delete scan document from Firestore.

        Args:
            scan_id: ID of the scan

        Returns:
            True if deletion was successful, False otherwise
        """
        if not self.db:
            return False

        try:
            scan_ref = self.db.collection('scans').document(scan_id)
            scan_ref.delete()

            logger.info(f"Deleted scan document for {scan_id}")
            return True

        except Exception as e:
            logger.error(f"Failed to delete scan document: {str(e)}")
            return False

    def is_configured(self) -> bool:
        """
        Check if Firebase is properly configured.

        Returns:
            True if configured, False otherwise
        """
        return self.db is not None


# Singleton instance
_firebase_service: Optional[FirebaseService] = None


def get_firebase_service() -> Optional[FirebaseService]:
    """
    Get or create the Firebase service singleton.

    Returns:
        FirebaseService instance or None if not configured
    """
    global _firebase_service

    if _firebase_service is None:
        _firebase_service = FirebaseService()

    return _firebase_service if _firebase_service.is_configured() else None
