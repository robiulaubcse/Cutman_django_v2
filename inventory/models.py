"""
Inventory domain: the legacy Firestore ``rolls`` and ``trims`` collections.

Both keep plain document ids (no hard FK constraints): the legacy database
had none, the frontend manages every cascade explicitly, and orphaned
documents from partial legacy exports must survive the import.
"""
from __future__ import annotations

from django.db import models

from dataapi.documents import DocumentModel
from orders.models import C_COLLATION, Order


class Roll(DocumentModel):
    """Legacy ``rolls`` document. Primary key = Firestore document id."""

    # Primary key = legacy document id (client-generated auto-id).
    id = models.CharField(max_length=128, primary_key=True)

    # Derived / indexed columns (data remains authoritative).
    status = models.CharField(max_length=32, blank=True, default="", db_index=True)
    received_at = models.CharField(max_length=64, blank=True, default="", db_collation=C_COLLATION)
    style_code = models.CharField(max_length=128, blank=True, default="", db_index=True)

    # Convenience relationship (SET_NULL: an orphaned roll is preserved, with
    # ``data.orderId`` still holding the legacy value).
    order = models.ForeignKey(
        Order,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="rolls",
        db_column="order_id",
    )

    DERIVED_FIELDS = {
        "status": "status",
        "receivedAt": "received_at",
        "styleCode": "style_code",
    }

    class Meta:
        db_table = "rolls"
        indexes = [
            models.Index(fields=["-received_at"], name="rolls_received_at_idx"),
        ]

    def __str__(self) -> str:  # pragma: no cover
        return f"{self.id} ({self.data.get('factoryRollNo') or ''})"


class OrderTrims(DocumentModel):
    """
    Legacy ``trims`` document — document id equals the order id
    (``doc(db, 'trims', selectedOrder.id)``). Plain character primary key
    (no FK), mirroring the constraint-free legacy collection.
    """

    # Primary key = legacy document id (= order id).
    order_id = models.CharField(max_length=128, primary_key=True)

    DERIVED_FIELDS = {"orderId": "order_id"}

    class Meta:
        db_table = "trims"
