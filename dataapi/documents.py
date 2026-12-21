"""
Document model infrastructure.

Every legacy Firestore collection is mapped to a Django model that keeps the
**complete Firestore document** in ``data`` (JSONB) as the source of truth,
plus a small set of *derived* columns used for filtering, ordering and
foreign-key relationships.

Design rationale
----------------
* ``data`` guarantees byte-fidelity with the legacy documents (including
  fields the frontend writes ad-hoc, backup/restore payloads and unknown keys
  from imports) — nothing is ever silently discarded.
* Derived columns give real database indexes/constraints for the exact
  query patterns the frontend uses (``where ==`` / ``where in`` /
  ``orderBy``) and model the real relationships between entities.
* ``version`` supports optimistic concurrency for the transaction API
  (Firestore-style conflict detection), ``updated_at`` drives the realtime
  stream change detection.
"""
from __future__ import annotations

from django.db import models


class DocumentModel(models.Model):
    """Base class for all Firestore-document-backed models."""

    # Full legacy document (without the id, which is the primary key).
    data = models.JSONField(default=dict, blank=True)

    # Optimistic-concurrency version, bumped on every write.
    version = models.PositiveIntegerField(default=0)

    # Change detection for the realtime stream.
    updated_at = models.DateTimeField(auto_now=True, db_index=True)

    class Meta:
        abstract = True

    # Subclasses declare fs-field -> column mappings for derived columns.
    DERIVED_FIELDS: dict[str, str] = {}

    # Subclasses may declare a field to extract the document id from
    # (defaults to the model primary key).
    ID_FROM_DATA_FIELD: str | None = None

    # ------------------------------------------------------------------
    def extract_derived(self) -> None:
        """Populate derived columns from ``self.data`` (single write path)."""
        data = self.data or {}
        for fs_field, column in self.DERIVED_FIELDS.items():
            value = data.get(fs_field)
            if value is None:
                value = ""
            elif not isinstance(value, str):
                value = str(value)
            setattr(self, column, value)

    @classmethod
    def apply_document(cls, data: dict, *, instance=None) -> "DocumentModel":
        """
        Build (or update) a model instance from a full Firestore document dict.
        Unknown keys stay inside ``data`` untouched.
        """
        instance = instance or cls()
        instance.data = dict(data)
        instance.extract_derived()
        return instance

    def save(self, *args, **kwargs):
        # Derived columns are always re-extracted so ``data`` stays the single
        # source of truth even when a model is edited through the Django admin
        # or an import command.
        if self.data is None:
            self.data = {}
        self.extract_derived()
        if "update_fields" in kwargs and kwargs["update_fields"] is not None:
            kwargs["update_fields"] = list(set(kwargs["update_fields"]) | {"data", "updated_at"})
        return super().save(*args, **kwargs)

    # ------------------------------------------------------------------
    # Legacy document serialization
    # ------------------------------------------------------------------
    def to_fs_dict(self) -> dict:
        """Return the legacy Firestore document (id excluded)."""
        return dict(self.data or {})

    @property
    def fs_id(self) -> str:
        return str(self.pk)

    def apply_fs_document(self, doc: dict, *, partial: bool = False) -> None:
        """
        Apply a Firestore document/patch.

        ``partial=False`` -> full replace (setDoc without merge)
        ``partial=True``  -> merge (setDoc merge / updateDoc)
        """
        if partial:
            merged = dict(self.data or {})
            for key, value in doc.items():
                if value is DELETE_FIELD:
                    merged.pop(key, None)
                else:
                    merged[key] = value
            self.data = merged
        else:
            self.data = dict(doc)
        self.extract_derived()

    def bump_version(self) -> None:
        self.version = (self.version or 0) + 1


class _DeleteField:
    """Sentinel produced by the API layer for Firestore's deleteField()."""

    def __repr__(self) -> str:  # pragma: no cover
        return "<DELETE_FIELD>"


DELETE_FIELD = _DeleteField()
