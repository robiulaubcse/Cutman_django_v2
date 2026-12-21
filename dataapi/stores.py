"""
Document stores: map (collection, doc_id) operations onto Django models.

A store owns everything collection-specific — fetching, serializing,
creating/updating instances, resolving relationships and deleting — while
authorization and change logging live in ``dataapi.service`` so that CRUD,
batch and transaction endpoints all share one code path.
"""
from __future__ import annotations

import importlib
from typing import Optional

from django.db import models
from rest_framework.exceptions import APIException

from .registry import CollectionSpec


class StoreError(APIException):
    """
    Business/protocol error carrying a Firestore-style error code
    (e.g. ``permission-denied``, ``not-found``, ``aborted``).
    """

    default_code = "error"
    default_detail = "Request failed."

    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(detail=message, code=status)
        self.code = code
        self.message = message
        self.status_code = status


def resolve_model(spec: CollectionSpec) -> type[models.Model]:
    module_path, _, name = spec.model_path.rpartition(".")
    return getattr(importlib.import_module(module_path), name)


class BaseStore:
    """Generic store for DocumentModel-backed collections."""

    def __init__(self, spec: CollectionSpec):
        self.spec = spec
        self._model = None

    # -- model ------------------------------------------------------------
    @property
    def model(self) -> type[models.Model]:
        if self._model is None:
            self._model = resolve_model(self.spec)
        return self._model

    # -- reads ------------------------------------------------------------
    def fetch(self, doc_id: str, parent_id: Optional[str], for_update: bool = False):
        qs = self.model.objects.filter(pk=doc_id)
        if for_update:
            qs = qs.select_for_update()
        return qs.first()

    def get_data(self, instance) -> Optional[dict]:
        """The stored document, or None when the document does not exist."""
        if instance is None:
            return None
        return instance.to_fs_dict()

    def doc_exists(self, instance) -> bool:
        return instance is not None

    def doc_id_of(self, instance) -> str:
        return str(instance.pk)

    def serialize(self, instance, doc_id: str) -> dict:
        return {"id": doc_id, "data": instance.to_fs_dict()}

    def base_queryset(self, parent_id: Optional[str]) -> models.QuerySet:
        return self.model.objects.all()

    # -- writes -----------------------------------------------------------
    def resolve_relations(self, instance) -> None:
        """Hook for FK resolution from ``data`` (overridden where needed)."""

    def build(self, doc_id: str, parent_id: Optional[str], data: dict):
        instance = self.model(pk=doc_id)
        instance.data = dict(data)
        instance.extract_derived()
        self.resolve_relations(instance)
        return instance

    def apply(self, instance, data: dict) -> None:
        instance.data = dict(data)
        instance.extract_derived()
        self.resolve_relations(instance)

    def delete_instance(self, instance) -> None:
        instance.delete()


class UserStore(BaseStore):
    """
    The ``users`` collection maps onto the auth account row.

    Document existence == profile existence (``data`` non-empty); deleting a
    profile clears it while the credential row survives — exactly like the
    legacy flow where ``deleteDoc(users/{uid})`` never touched the Firebase
    Auth account.
    """

    def fetch(self, doc_id: str, parent_id: Optional[str], for_update: bool = False):
        qs = self.model.objects.filter(uid=doc_id)
        if for_update:
            qs = qs.select_for_update()
        return qs.first()

    def get_data(self, instance) -> Optional[dict]:
        if instance is None or not instance.has_profile:
            return None
        return instance.to_fs_dict()

    def doc_exists(self, instance) -> bool:
        return instance is not None and instance.has_profile

    def doc_id_of(self, instance) -> str:
        return str(instance.uid)

    def serialize(self, instance, doc_id: str) -> dict:
        return {"id": doc_id, "data": instance.to_fs_dict()}

    def base_queryset(self, parent_id: Optional[str]) -> models.QuerySet:
        # Only rows carrying a profile document are documents in Firestore.
        return self.model.objects.filter(profile_created=True)

    def build(self, doc_id: str, parent_id: Optional[str], data: dict):
        # The auth row usually already exists (register creates it first, the
        # profile document follows) — reuse it so auto fields such as
        # ``created_at`` keep their stored value. Only a profile without any
        # credential row needs a synthesized, non-loginable account.
        instance = self.fetch(doc_id, None)
        if instance is None:
            email = str(data.get("email") or "").strip()
            if not email or self.model.objects.filter(email__iexact=email).exists():
                # Profile without a matching credential row (legacy import /
                # anomaly): synthesize a unique, non-loginable address so the
                # document is preserved without colliding with real accounts.
                email = f"{doc_id}@local.app"
                if self.model.objects.filter(email__iexact=email).exists():
                    email = f"{doc_id}@profile.local.app"
            instance = self.model(uid=doc_id, email=email)
            instance.set_unusable_password()
        instance.data = dict(data)
        instance._extract_profile()
        return instance

    def apply(self, instance, data: dict) -> None:
        instance.data = dict(data)
        instance._extract_profile()

    def delete_instance(self, instance) -> None:
        # deleteDoc(users/{uid}): the profile document disappears; the auth
        # account (credential row) survives and is removed separately through
        # the admin auth API — mirroring the legacy two-step deletion.
        instance.data = {}
        instance._extract_profile()
        instance.save(update_fields=["data"])


class AttachmentStore(BaseStore):
    """
    ``orders/{orderId}/attachments`` — composite identity (parent, id).

    Path membership follows ``data.associatedRequisitionId`` (the create rule
    forces it to equal the parent id); the FK column additionally models the
    relationship whenever the parent row exists.
    """

    def fetch(self, doc_id: str, parent_id: Optional[str], for_update: bool = False):
        qs = self.model.objects.filter(attachment_id=doc_id)
        if parent_id:
            qs = qs.filter(data__associatedRequisitionId=parent_id)
        if for_update:
            qs = qs.select_for_update()
        return qs.first()

    def base_queryset(self, parent_id: Optional[str]) -> models.QuerySet:
        qs = self.model.objects.all()
        if parent_id:
            qs = qs.filter(data__associatedRequisitionId=parent_id)
        return qs

    def doc_id_of(self, instance) -> str:
        return instance.attachment_id

    def serialize(self, instance, doc_id: str) -> dict:
        return {"id": doc_id, "data": instance.to_fs_dict()}

    def resolve_relations(self, instance) -> None:
        order_id = str((instance.data or {}).get("associatedRequisitionId") or "")
        if order_id:
            # Only link when the parent row exists (orphan documents keep a
            # NULL FK; their parent id remains in ``data``).
            from orders.models import Order

            instance.order_id = order_id if Order.objects.filter(pk=order_id).exists() else None
        else:
            instance.order_id = None

    def build(self, doc_id: str, parent_id: Optional[str], data: dict):
        instance = self.model(attachment_id=doc_id)
        instance.data = dict(data)
        instance.extract_derived()
        self.resolve_relations(instance)
        return instance

    def delete_instance(self, instance) -> None:
        instance.delete()


_STORE_CACHE: dict[str, BaseStore] = {}


def get_store(spec: CollectionSpec) -> BaseStore:
    store = _STORE_CACHE.get(spec.key)
    if store is None:
        if spec.store_path:
            module_path, _, name = spec.store_path.rpartition(".")
            cls = getattr(importlib.import_module(module_path), name)
        else:
            cls = BaseStore
        store = cls(spec)
        _STORE_CACHE[spec.key] = store
    return store
