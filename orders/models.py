"""
Orders domain: the legacy Firestore ``orders`` collection, the
``orders/{orderId}/attachments`` subcollection (tech packs) and the
``styleFeedbacks`` collection.

Relationship notes (Firestore had no referential integrity, and the frontend
manages every cascade explicitly):

* ``OrderAttachment.order`` — nullable FK with CASCADE: when the parent order
  row exists the FK models the real subcollection relationship; orphan
  attachments (parent row absent, e.g. partial legacy exports) keep working
  because the parent id also lives in ``data.associatedRequisitionId``.
* ``StyleFeedback`` — plain document id (= order id), NO FK constraint, so
  orphaned feedback documents from legacy data are preserved instead of
  failing the import (the frontend deletes them explicitly on cascade).
"""
from __future__ import annotations

from django.db import models

from dataapi.documents import DocumentModel

# ISO-8601 strings are ordered byte-wise by Firestore; the C collation gives
# PostgreSQL identical ordering semantics for the derived date columns.
# SQLite has no "C" collation but is byte-wise by default (see config.collation).
from config.collation import C_COLLATION  # noqa: E402  (re-exported for sibling apps)


class Order(DocumentModel):
    """Legacy ``orders`` document. Primary key = Firestore document id."""

    # Primary key = legacy document id (client-generated auto-id).
    id = models.CharField(max_length=128, primary_key=True)

    # Derived / indexed columns (data remains authoritative).
    created_at = models.CharField(max_length=64, blank=True, default="", db_collation=C_COLLATION)
    status = models.CharField(max_length=32, blank=True, default="")
    style_code = models.CharField(max_length=128, blank=True, default="", db_index=True)

    DERIVED_FIELDS = {
        "createdAt": "created_at",
        "status": "status",
        "styleCode": "style_code",
    }

    class Meta:
        db_table = "orders"
        indexes = [
            models.Index(fields=["-created_at"], name="orders_created_at_idx"),
        ]

    def __str__(self) -> str:  # pragma: no cover
        return f"{self.id} ({self.data.get('styleCode') or self.style_code})"


class OrderAttachment(DocumentModel):
    """
    Legacy ``orders/{orderId}/attachments`` document (tech-pack file record).

    One row per Firestore document; ``(order, attachment_id)`` mirrors the
    subcollection doc-id identity whenever the parent order row exists.
    """

    order = models.ForeignKey(
        Order,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="attachments",
        db_column="order_id",
    )
    # Firestore document id of the attachment (server-issued random hex id).
    attachment_id = models.CharField(max_length=128, default="")

    # NOTE: no DERIVED_FIELDS mapping to ``order`` — the parent FK is resolved
    # by the store (the parent row may be absent for orphaned documents).

    class Meta:
        db_table = "order_attachments"
        constraints = [
            models.UniqueConstraint(fields=["order", "attachment_id"], name="uniq_attachment_doc"),
        ]

    @property
    def fs_id(self) -> str:
        return self.attachment_id

    def save(self, *args, **kwargs):
        # Keep the composite identity consistent: data.id is the document id.
        if self.data and not self.attachment_id:
            self.attachment_id = str(self.data.get("id") or "")
        return super().save(*args, **kwargs)


class StyleFeedback(DocumentModel):
    """
    Legacy ``styleFeedbacks`` document — document id equals the order id.

    Plain character primary key (no FK): the legacy database had no
    constraints here and orphaned documents must survive the import.
    """

    # Primary key = legacy document id (= order id).
    order_id = models.CharField(max_length=128, primary_key=True)

    DERIVED_FIELDS = {"orderId": "order_id"}

    class Meta:
        db_table = "style_feedbacks"
