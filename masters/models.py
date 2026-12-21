"""
Masters domain: the legacy Firestore ``patternMasters`` collection.

Document id = slugified loginId (``buildPatternMasterDocId``).
"""
from __future__ import annotations

from django.db import models

from dataapi.documents import DocumentModel
from orders.models import C_COLLATION


class PatternMaster(DocumentModel):
    """Legacy ``patternMasters`` document."""

    # Primary key = legacy document id (slug of loginId/name).
    id = models.CharField(max_length=128, primary_key=True)

    # Derived / indexed columns (data remains authoritative).
    name = models.CharField(max_length=255, blank=True, default="", db_index=True)
    login_id = models.CharField(max_length=255, blank=True, default="", db_index=True)
    uid = models.CharField(max_length=128, blank=True, default="", db_index=True)
    active = models.BooleanField(default=True)
    updated_at_legacy = models.CharField(
        max_length=64, blank=True, default="", db_collation=C_COLLATION
    )

    DERIVED_FIELDS = {
        "name": "name",
        "loginId": "login_id",
        "uid": "uid",
        "updatedAt": "updated_at_legacy",
    }

    class Meta:
        db_table = "pattern_masters"
        indexes = [
            models.Index(fields=["-updated_at_legacy"], name="pattern_masters_updated_idx"),
        ]

    def __str__(self) -> str:  # pragma: no cover
        return f"{self.name} ({self.login_id})"

    def extract_derived(self) -> None:
        super().extract_derived()
        data = self.data or {}
        self.active = bool(data.get("active", True))
