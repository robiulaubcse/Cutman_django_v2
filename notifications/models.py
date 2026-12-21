"""
Notifications domain: the legacy Firestore ``notifications`` collection.

Document id = ``req_{orderId}_{masterSlug}`` (deterministic).
"""
from __future__ import annotations

from django.db import models

from dataapi.documents import DocumentModel
from orders.models import C_COLLATION


class Notification(DocumentModel):
    """Legacy ``notifications`` document."""

    # Primary key = legacy document id (req_{orderId}_{masterSlug}).
    id = models.CharField(max_length=255, primary_key=True)

    # Derived / indexed columns (data remains authoritative).
    recipient_uid = models.CharField(max_length=128, blank=True, default="", db_index=True)
    recipient_master = models.CharField(max_length=255, blank=True, default="", db_index=True)
    requisition_id = models.CharField(max_length=128, blank=True, default="", db_index=True)
    created_at = models.CharField(max_length=64, blank=True, default="", db_collation=C_COLLATION)

    DERIVED_FIELDS = {
        "recipientUid": "recipient_uid",
        "recipientMaster": "recipient_master",
        "requisitionId": "requisition_id",
        "createdAt": "created_at",
    }

    class Meta:
        db_table = "notifications"
        indexes = [
            models.Index(fields=["-created_at"], name="notifications_created_at_idx"),
        ]

    def __str__(self) -> str:  # pragma: no cover
        return self.id
