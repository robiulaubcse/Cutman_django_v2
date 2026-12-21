"""
dataapi models: the realtime change log and the legacy ``test`` collection.

Every document write performed through the document API records a
``ChangeLog`` row inside the same database transaction. The SSE stream polls
this table (monotonic integer cursor) so that creations, updates **and**
deletions are all observable by connected clients — deletions would be
invisible to a plain ``updated_at`` scan.
"""
from __future__ import annotations

from django.db import models

from dataapi.documents import DocumentModel


class ChangeLog(models.Model):
    """One row per document mutation (created / updated / deleted)."""

    # Monotonic cursor: clients resume the stream with ``id > last_seen``.
    id = models.BigAutoField(primary_key=True)

    # Routing key: registered collection key ('orders', 'attachments', ...).
    collection = models.CharField(max_length=64, db_index=True)
    # Full document path: 'orders/abc' or 'orders/abc/attachments/xyz'.
    path = models.CharField(max_length=512)
    # Document id within its collection.
    doc_id = models.CharField(max_length=128)
    # Parent document id for subcollections ('' for top-level collections).
    parent_id = models.CharField(max_length=128, blank=True, default="")

    op = models.CharField(max_length=16)  # created | updated | deleted
    changed_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        db_table = "fs_change_log"
        ordering = ["id"]


class TestDoc(DocumentModel):
    """Legacy ``test`` collection (connectivity probe: ``test/connection``)."""

    id = models.CharField(max_length=128, primary_key=True)

    class Meta:
        db_table = "fs_test_docs"
