"""
Production domain: the legacy Firestore ``cutPlans`` collection.

Document id = MRN number (``BDL-YYYYMMDD-XXXX``), chosen client-side.
"""
from __future__ import annotations

from django.db import models

from dataapi.documents import DocumentModel
from orders.models import C_COLLATION, Order


class CutPlan(DocumentModel):
    """Legacy ``cutPlans`` document. Primary key = MRN number."""

    # Primary key = legacy document id (the MRN, e.g. BDL-20261212-0427).
    id = models.CharField(max_length=64, primary_key=True)

    # Derived / indexed columns (data remains authoritative).
    status = models.CharField(max_length=32, blank=True, default="", db_index=True)
    created_at = models.CharField(max_length=64, blank=True, default="", db_collation=C_COLLATION)

    # Relationship (CASCADE matches the frontend's explicit cascade delete of
    # a requisition's plans; nullable so orphaned plans from legacy data
    # survive the import — their ``data.orderId`` is preserved regardless).
    order = models.ForeignKey(
        Order,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="cut_plans",
        db_column="order_id",
    )

    DERIVED_FIELDS = {
        "status": "status",
        "createdAt": "created_at",
    }

    class Meta:
        db_table = "cut_plans"
        indexes = [
            models.Index(fields=["-created_at"], name="cut_plans_created_at_idx"),
        ]

    def __str__(self) -> str:  # pragma: no cover
        return f"{self.id} ({self.status})"
