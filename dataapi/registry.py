"""
Registry mapping legacy Firestore collections onto Django models.

The document API serves every collection through this registry, so the
frontend's collection paths (``orders``, ``orders/{id}/attachments``, ...)
resolve to exactly one model + store each.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class CollectionSpec:
    """Static description of one Firestore collection."""

    # Registry key ('orders', 'attachments', ...); doubles as the ChangeLog
    # routing key.
    key: str
    # Canonical collection path template: 'orders' or 'orders/{}/attachments'.
    path: str
    # Model class name (resolved lazily via get_model() to avoid import
    # cycles at module load).
    model_path: str  # e.g. 'orders.models.Order'
    # Subcollection parent registry key ('orders' for attachments).
    parent_key: Optional[str] = None
    # Document id constraints (isValidId from firestore.rules).
    max_id_length: int = 128
    id_pattern: Optional[str] = None  # regex source, None = any non-empty id
    # Store override (dotted path); None -> generic ORM store.
    store_path: Optional[str] = None

    @property
    def is_subcollection(self) -> bool:
        return self.parent_key is not None


def _spec(**kwargs) -> CollectionSpec:
    return CollectionSpec(**kwargs)


COLLECTIONS: dict[str, CollectionSpec] = {
    "users": _spec(
        key="users",
        path="users",
        model_path="accounts.models.User",
        store_path="dataapi.stores.UserStore",
    ),
    "patternMasters": _spec(key="patternMasters", path="patternMasters", model_path="masters.models.PatternMaster"),
    "orders": _spec(key="orders", path="orders", model_path="orders.models.Order"),
    "attachments": _spec(
        key="attachments",
        path="orders/{}/attachments",
        model_path="orders.models.OrderAttachment",
        parent_key="orders",
        store_path="dataapi.stores.AttachmentStore",
    ),
    "rolls": _spec(key="rolls", path="rolls", model_path="inventory.models.Roll"),
    "trims": _spec(key="trims", path="trims", model_path="inventory.models.OrderTrims"),
    "cutPlans": _spec(key="cutPlans", path="cutPlans", model_path="production.models.CutPlan"),
    "styleFeedbacks": _spec(
        key="styleFeedbacks", path="styleFeedbacks", model_path="orders.models.StyleFeedback"
    ),
    "notifications": _spec(
        key="notifications", path="notifications", model_path="notifications.models.Notification"
    ),
    "test": _spec(key="test", path="test", model_path="dataapi.models.TestDoc"),
}


class PathError(ValueError):
    """Raised for malformed document/collection paths."""


def parse_doc_path(path: str) -> tuple[CollectionSpec, str, Optional[str]]:
    """
    Parse a document path.

    Returns ``(spec, doc_id, parent_id)``; ``parent_id`` is None for
    top-level collections.
    """
    parts = [p for p in (path or "").split("/") if p != ""]
    if len(parts) == 2:
        spec = COLLECTIONS.get(parts[0])
        if spec is None or spec.is_subcollection:
            raise PathError(f"Unknown collection in path: {path}")
        _validate_id(spec, parts[1])
        return spec, parts[1], None
    if len(parts) == 4:
        parent_spec = COLLECTIONS.get(parts[0])
        if parent_spec is None or parent_spec.is_subcollection:
            raise PathError(f"Unknown parent collection in path: {path}")
        if parts[2] != "attachments":
            raise PathError(f"Unknown subcollection in path: {path}")
        spec = COLLECTIONS[parts[2]]
        _validate_id(spec, parts[3])
        return spec, parts[3], parts[1]
    raise PathError(f"Invalid document path: {path!r}")


def parse_collection_path(path: str) -> tuple[CollectionSpec, Optional[str]]:
    """
    Parse a collection path.

    Returns ``(spec, parent_id)``; ``parent_id`` is set for subcollections
    (e.g. ``orders/abc/attachments``).
    """
    parts = [p for p in (path or "").split("/") if p != ""]
    if len(parts) == 1:
        spec = COLLECTIONS.get(parts[0])
        if spec is None or spec.is_subcollection:
            raise PathError(f"Unknown collection: {path}")
        return spec, None
    if len(parts) == 3:
        parent_spec = COLLECTIONS.get(parts[0])
        if parent_spec is None or parts[2] != "attachments":
            raise PathError(f"Unknown collection: {path}")
        return COLLECTIONS["attachments"], parts[1]
    raise PathError(f"Invalid collection path: {path!r}")


def _validate_id(spec: CollectionSpec, doc_id: str) -> None:
    import re

    if not doc_id or len(doc_id) > spec.max_id_length:
        raise PathError(f"Invalid document id: {doc_id!r}")
    if spec.id_pattern and not re.match(spec.id_pattern, doc_id):
        raise PathError(f"Invalid document id: {doc_id!r}")


def collection_path_of(spec: CollectionSpec, parent_id: Optional[str] = None) -> str:
    """Concrete collection path for a spec (with parent id substituted)."""
    if spec.is_subcollection:
        return spec.path.replace("{}", parent_id or "")
    return spec.path


def doc_path_of(spec: CollectionSpec, doc_id: str, parent_id: Optional[str] = None) -> str:
    """Concrete document path (``orders/abc`` / ``orders/abc/attachments/x``)."""
    if spec.is_subcollection:
        return f"{collection_path_of(spec, parent_id)}/{doc_id}"
    return f"{spec.path}/{doc_id}"
