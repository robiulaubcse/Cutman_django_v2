"""
Service-level tests for ``dataapi.service`` — the document-API core behind
``/api/fs/*`` (``read_doc`` / ``query_docs*`` / ``count_docs`` / ``set_doc``
/ ``update_doc`` / ``delete_doc`` / ``commit_batch`` / ``commit_transaction``).

The views in ``dataapi.views`` are thin wrappers around exactly these calls,
so everything is exercised at the service level, grouped by area:

* reads: getDoc envelope, path errors, per-rule denial
* query evaluation: ``where`` push-down, ``orderBy`` type-ranking emulation,
  multi-key ordering, ``limit``, cursor and count
* writes: setDoc full replace vs merge, ``deleteKeys`` (deleteField()),
  updateDoc patch semantics, optimistic ``version`` bumping, change logging
* deletes: idempotency, parent->attachment cascade, orphan attachments,
  profile documents vs credential rows
* batch / transaction commits: atomic rollback, optimistic ``aborted``
  (HTTP 409) checks, write-op validation
* permission failures for every mutation verb

Style mirrors ``dataapi.tests`` / ``dataapi.tests_import``: plain
``assertEqual`` / ``assertTrue`` / ``assertRaises``, no external frameworks,
no network.

Every test passes: the two defects these tests originally pinned as
``expectedFailure`` (transaction reads skipping read rules; non-object
batch/transaction entries crashing with ``AttributeError``) are fixed in
``service.py``.
"""
from __future__ import annotations

from django.contrib.auth import get_user_model
from django.test import TestCase

from dataapi import service
from dataapi.models import ChangeLog, TestDoc
from masters.models import PatternMaster
from orders.models import Order, OrderAttachment

User = get_user_model()


def make_user(email: str, roles: list, **profile) -> User:
    """Credential row plus its ``users/{uid}`` profile document (see tests.py)."""
    user = User.objects.create_user(email=email, password="secret123")
    user.data = {"uid": user.uid, "roles": list(roles), **profile}
    user.save()
    return user


class ServiceTestCase(TestCase):
    def setUp(self):
        self.admin = make_user("admin-svc@test.local", ["ADMIN"])
        self.planner = make_user("planner-svc@test.local", ["PLANNER"])
        self.merch = make_user("merch-svc@test.local", ["MERCHANDISER"])
        self.sewing = make_user("sewing-svc@test.local", ["SEWING"])
        self.pending = make_user("pending-svc@test.local", ["PENDING"])

    def expect_error(self, code: str, status: int, fn, *args, **kwargs):
        """Assert ``fn`` raises the Firestore-style ``StoreError``."""
        with self.assertRaises(service.StoreError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, code)
        self.assertEqual(ctx.exception.status_code, status)
        return ctx.exception

    def set_order(self, doc_id: str, data: dict, user=None):
        return service.set_doc(user or self.admin, f"orders/{doc_id}", data)

    @staticmethod
    def ids(docs: list) -> list:
        return [doc["id"] for doc in docs]


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------
class ReadDocTests(ServiceTestCase):
    def test_read_existing_document(self):
        self.set_order("r1", {"styleCode": "ST-1", "status": "open"})

        doc = service.read_doc(self.admin, "orders/r1")

        self.assertEqual(doc["id"], "r1")
        self.assertTrue(doc["exists"])
        self.assertEqual(doc["data"], {"styleCode": "ST-1", "status": "open"})
        self.assertEqual(doc["version"], "1")
        self.assertIsInstance(doc["cursor"], int)

    def test_read_missing_document(self):
        doc = service.read_doc(self.admin, "orders/r-missing")

        self.assertFalse(doc["exists"])
        self.assertIsNone(doc["data"])
        self.assertIsNone(doc["version"])
        self.assertIn("cursor", doc)

    def test_read_rejects_malformed_path(self):
        self.expect_error("invalid-argument", 400, service.read_doc, self.admin, "orders")
        self.expect_error("invalid-argument", 400, service.read_doc, self.admin, "nope/r1")
        self.expect_error("invalid-argument", 400, service.read_doc, self.admin, "")

    def test_read_denied_for_unapproved_user(self):
        self.set_order("r2", {"status": "open"})

        self.expect_error("permission-denied", 403, service.read_doc, self.pending, "orders/r2")

    def test_read_missing_document_is_still_rule_gated(self):
        # getDoc on a missing document: the collection rule is evaluated
        # against an empty document, so an unapproved caller is still denied.
        self.expect_error(
            "permission-denied", 403, service.read_doc, self.pending, "orders/r-none"
        )

    def test_users_document_readable_by_owner_and_admin_only(self):
        self.expect_error(
            "permission-denied", 403, service.read_doc, self.pending, f"users/{self.planner.uid}"
        )
        own = service.read_doc(self.pending, f"users/{self.pending.uid}")
        self.assertTrue(own["exists"])
        self.assertEqual(own["data"]["roles"], ["PENDING"])
        other = service.read_doc(self.admin, f"users/{self.pending.uid}")
        self.assertTrue(other["exists"])

    def test_read_subcollection_document_loads_parent(self):
        self.set_order("r3", {"createdBy": self.admin.uid})
        service.set_doc(
            self.admin,
            "orders/r3/attachments/att1",
            {
                "id": "att1",
                "associatedRequisitionId": "r3",
                "uploadedByUid": self.admin.uid,
                "fileName": "pack.pdf",
                "fileSize": 1024,
            },
        )

        doc = service.read_doc(self.admin, "orders/r3/attachments/att1")

        self.assertTrue(doc["exists"])
        self.assertEqual(doc["data"]["fileName"], "pack.pdf")


# ---------------------------------------------------------------------------
# Query evaluation: push-down, paths, counts, cursors
# ---------------------------------------------------------------------------
class QueryTests(ServiceTestCase):
    def setUp(self):
        super().setUp()
        self.set_order("q-open1", {"status": "open", "seq": 1})
        self.set_order("q-open2", {"status": "open", "seq": 2})
        self.set_order("q-draft", {"status": "draft", "seq": 3})
        self.set_order("q-closed", {"status": "closed", "seq": 4})

    def test_where_equals_is_pushed_down(self):
        docs = service.query_docs(self.admin, "orders", [["status", "==", "open"]])
        self.assertEqual(sorted(self.ids(docs)), ["q-open1", "q-open2"])

    def test_where_in_is_pushed_down(self):
        docs = service.query_docs(self.admin, "orders", [["status", "in", ["open", "draft"]]])
        self.assertEqual(len(docs), 3)
        self.assertIn("q-draft", self.ids(docs))
        self.assertNotIn("q-closed", self.ids(docs))

    def test_where_clause_must_be_a_triple(self):
        self.expect_error(
            "invalid-argument", 400, service.query_docs, self.admin, "orders", [["status", "open"]]
        )

    def test_where_rejects_unsupported_operator(self):
        self.expect_error(
            "invalid-argument", 400, service.query_docs, self.admin, "orders", [["status", ">", "open"]]
        )

    def test_where_in_requires_an_array_value(self):
        self.expect_error(
            "invalid-argument", 400, service.query_docs, self.admin, "orders", [["status", "in", "open"]]
        )

    def test_query_rejects_invalid_collection_path(self):
        self.expect_error("invalid-argument", 400, service.query_docs, self.admin, "")
        self.expect_error("invalid-argument", 400, service.query_docs, self.admin, "orders/q-open1")
        self.expect_error(
            "invalid-argument", 400, service.query_docs, self.admin, "orders/q-open1/attachments/a1/extra"
        )

    def test_count_docs_matches_the_readable_query(self):
        self.assertEqual(service.count_docs(self.admin, "orders"), 4)
        self.assertEqual(service.count_docs(self.admin, "orders", [["status", "==", "open"]]), 2)

    def test_query_docs_page_returns_docs_and_cursor(self):
        docs, cursor = service.query_docs_page(self.admin, "orders")

        self.assertEqual(len(docs), 4)
        self.assertIsInstance(cursor, int)
        # The cursor is the change-log high-water mark for the realtime floor.
        self.assertEqual(cursor, service.current_cursor())
        self.assertGreater(cursor, 0)


# ---------------------------------------------------------------------------
# Query evaluation: orderBy emulation
# ---------------------------------------------------------------------------
class OrderingTests(ServiceTestCase):
    def setUp(self):
        super().setUp()
        for doc_id, data in [
            ("ord-missing", {}),
            ("ord-null", {"rank": None}),
            ("ord-false", {"rank": False}),
            ("ord-true", {"rank": True}),
            ("ord-two", {"rank": 2}),
            ("ord-ten", {"rank": 10.5}),
            ("ord-apple", {"rank": "apple"}),
            ("ord-banana", {"rank": "banana"}),
            ("ord-obj", {"rank": {"z": 1}}),
        ]:
            self.set_order(doc_id, data)

    @staticmethod
    def positions(docs: list) -> dict:
        return {doc["id"]: index for index, doc in enumerate(docs)}

    def test_order_by_ascending_ranks_nulls_first_then_types(self):
        docs = service.query_docs(self.admin, "orders", order_by=[["rank", "asc"]])
        pos = self.positions(docs)

        self.assertEqual(len(docs), 9)
        # null/missing share the first rank (tie order is unspecified).
        self.assertEqual(sorted([pos["ord-missing"], pos["ord-null"]]), [0, 1])
        self.assertLess(pos["ord-false"], pos["ord-true"])
        self.assertLess(pos["ord-true"], pos["ord-two"])
        self.assertLess(pos["ord-two"], pos["ord-ten"])
        self.assertLess(pos["ord-ten"], pos["ord-apple"])
        self.assertLess(pos["ord-apple"], pos["ord-banana"])
        self.assertLess(pos["ord-banana"], pos["ord-obj"])

    def test_order_by_descending_ranks_nulls_last(self):
        docs = service.query_docs(self.admin, "orders", order_by=[["rank", "desc"]])
        pos = self.positions(docs)

        self.assertEqual(len(docs), 9)
        self.assertEqual(sorted([pos["ord-missing"], pos["ord-null"]]), [7, 8])
        self.assertLess(pos["ord-obj"], pos["ord-banana"])
        self.assertLess(pos["ord-banana"], pos["ord-apple"])
        self.assertLess(pos["ord-apple"], pos["ord-ten"])
        self.assertLess(pos["ord-ten"], pos["ord-two"])
        self.assertLess(pos["ord-two"], pos["ord-true"])
        self.assertLess(pos["ord-true"], pos["ord-false"])


class MultiKeyOrderAndLimitTests(ServiceTestCase):
    def setUp(self):
        super().setUp()
        self.set_order("m-a1", {"group": "a", "rank": 1})
        self.set_order("m-a5", {"group": "a", "rank": 5})
        self.set_order("m-b1", {"group": "b", "rank": 1})

    def test_multi_key_order_by_applies_keys_in_sequence(self):
        docs = service.query_docs(
            self.admin, "orders", order_by=[["group", "asc"], ["rank", "desc"]]
        )
        self.assertEqual(self.ids(docs), ["m-a5", "m-a1", "m-b1"])

    def test_limit_trims_after_ordering(self):
        docs = service.query_docs(
            self.admin, "orders", order_by=[["group", "asc"], ["rank", "desc"]], limit=2
        )
        self.assertEqual(self.ids(docs), ["m-a5", "m-a1"])


# ---------------------------------------------------------------------------
# Query evaluation: rule filtering
# ---------------------------------------------------------------------------
class VisibilityTests(ServiceTestCase):
    def test_unapproved_user_sees_no_documents(self):
        self.set_order("v1", {"status": "open"})

        self.assertEqual(service.query_docs(self.pending, "orders"), [])
        self.assertEqual(service.count_docs(self.pending, "orders"), 0)

    def test_users_query_returns_only_own_document(self):
        docs = service.query_docs(self.pending, "users")
        self.assertEqual(self.ids(docs), [self.pending.uid])
        self.assertEqual(len(service.query_docs(self.admin, "users")), 5)

    def test_notification_query_filtered_by_recipient(self):
        service.set_doc(
            self.admin, "notifications/n1", {"recipientUid": self.sewing.uid, "title": "mine"}
        )
        service.set_doc(
            self.admin, "notifications/n2", {"recipientUid": "someone-else", "title": "theirs"}
        )

        self.assertEqual(self.ids(service.query_docs(self.sewing, "notifications")), ["n1"])
        # Admins bypass the recipient predicate.
        self.assertEqual(len(service.query_docs(self.admin, "notifications")), 2)

    def test_subcollection_query_scoped_to_parent(self):
        self.set_order("v2", {"status": "open"})
        self.set_order("v3", {"status": "open"})
        attachment = {
            "associatedRequisitionId": "",
            "uploadedByUid": self.admin.uid,
            "fileName": "pack.pdf",
            "fileSize": 10,
        }
        service.set_doc(
            self.admin,
            "orders/v2/attachments/a-v2",
            dict(attachment, id="a-v2", associatedRequisitionId="v2"),
        )
        service.set_doc(
            self.admin,
            "orders/v3/attachments/a-v3",
            dict(attachment, id="a-v3", associatedRequisitionId="v3"),
        )

        docs = service.query_docs(self.admin, "orders/v2/attachments")

        self.assertEqual(self.ids(docs), ["a-v2"])
        self.assertEqual(
            ChangeLog.objects.get(path="orders/v2/attachments/a-v2").parent_id, "v2"
        )


# ---------------------------------------------------------------------------
# Writes: setDoc (full replace vs merge, deleteKeys)
# ---------------------------------------------------------------------------
class SetDocTests(ServiceTestCase):
    def test_create_bumps_version_and_logs_change(self):
        result = self.set_order("s1", {"status": "open"})

        self.assertEqual(result, {"id": "s1", "exists": True})
        order = Order.objects.get(pk="s1")
        self.assertEqual(order.version, 1)
        entry = ChangeLog.objects.get(path="orders/s1")
        self.assertEqual(entry.op, "created")
        self.assertEqual(entry.collection, "orders")
        self.assertEqual(entry.doc_id, "s1")
        self.assertEqual(entry.parent_id, "")

    def test_full_replace_drops_keys_absent_from_new_data(self):
        self.set_order("s2", {"a": 1, "b": 2})
        self.set_order("s2", {"b": 3})

        order = Order.objects.get(pk="s2")
        self.assertEqual(order.data, {"b": 3})
        self.assertEqual(order.version, 2, "every write bumps the optimistic version")
        entries = ChangeLog.objects.filter(path="orders/s2")
        self.assertEqual(entries.count(), 2)
        self.assertEqual(entries[1].op, "updated")

    def test_merge_keeps_existing_keys(self):
        self.set_order("s3", {"a": 1, "b": 2})
        service.set_doc(self.admin, "orders/s3", {"b": 3}, merge=True)

        self.assertEqual(Order.objects.get(pk="s3").data, {"a": 1, "b": 3})

    def test_merge_with_delete_keys_removes_fields(self):
        """deleteField() -> ``deleteKeys`` on the wire, applied by merge_doc."""
        self.set_order("s4", {"a": 1, "b": 2})
        service.set_doc(self.admin, "orders/s4", {"c": 3}, merge=True, delete_keys=["a"])

        self.assertEqual(Order.objects.get(pk="s4").data, {"b": 2, "c": 3})

    def test_full_replace_also_honours_delete_keys(self):
        self.set_order("s5", {"a": 1})
        service.set_doc(self.admin, "orders/s5", {"b": 2}, delete_keys=["a", "ghost"])

        self.assertEqual(Order.objects.get(pk="s5").data, {"b": 2})

    def test_merge_on_missing_document_creates_it(self):
        service.set_doc(self.admin, "orders/s6", {"status": "open"}, merge=True)

        order = Order.objects.get(pk="s6")
        self.assertEqual(order.data, {"status": "open"})
        self.assertEqual(order.version, 1)
        self.assertEqual(ChangeLog.objects.get(path="orders/s6").op, "created")

    def test_rejects_malformed_path(self):
        self.expect_error("invalid-argument", 400, service.set_doc, self.admin, "orders", {"a": 1})

    def test_create_denied_for_unapproved_user(self):
        self.expect_error(
            "permission-denied", 403, service.set_doc, self.pending, "orders/s7", {"status": "open"}
        )

        self.assertFalse(Order.objects.filter(pk="s7").exists())
        self.assertEqual(ChangeLog.objects.count(), 0, "denied writes must roll back")

    def test_create_denied_for_invalid_pattern_master_document(self):
        self.expect_error(
            "permission-denied",
            403,
            service.set_doc,
            self.admin,
            "patternMasters/pm1",
            {"name": "missing loginId/active"},
        )

        self.assertFalse(PatternMaster.objects.filter(pk="pm1").exists())

    def test_create_denied_on_read_only_collection(self):
        # The legacy ``test`` collection has no write rules -> default deny.
        self.expect_error(
            "permission-denied", 403, service.set_doc, self.admin, "test/probe", {"a": 1}
        )
        self.assertFalse(TestDoc.objects.filter(pk="probe").exists())

    def test_merchandiser_may_create_order_without_smv(self):
        self.set_order("s8", {"styleCode": "ST-1"}, user=self.merch)

        self.assertTrue(Order.objects.filter(pk="s8").exists())

    def test_create_denied_when_merchandiser_sets_smv(self):
        self.expect_error(
            "permission-denied",
            403,
            service.set_doc,
            self.merch,
            "orders/s9",
            {"styleCode": "ST-1", "smv": 4.5},
        )
        self.assertFalse(Order.objects.filter(pk="s9").exists())

    def test_full_replace_denied_outside_planner_whitelist(self):
        self.set_order("s10", {"styleCode": "ST-1", "status": "open"})

        self.expect_error(
            "permission-denied", 403, service.set_doc, self.planner, "orders/s10", {"styleCode": "ST-9"}
        )
        self.assertEqual(Order.objects.get(pk="s10").data["styleCode"], "ST-1")

    def test_planner_scoped_merge_update_is_allowed(self):
        self.set_order("s11", {"styleCode": "ST-1", "status": "open"})

        service.set_doc(self.planner, "orders/s11", {"allocatedMaster": "M-1"}, merge=True)

        order = Order.objects.get(pk="s11")
        self.assertEqual(order.data["allocatedMaster"], "M-1")
        self.assertEqual(order.version, 2)


# ---------------------------------------------------------------------------
# Writes: updateDoc (patch semantics)
# ---------------------------------------------------------------------------
class UpdateDocTests(ServiceTestCase):
    def test_update_merges_patch_and_delete_keys(self):
        self.set_order("u1", {"a": 1, "b": 2})

        service.update_doc(self.admin, "orders/u1", {"b": 3, "c": 4}, delete_keys=["a"])

        order = Order.objects.get(pk="u1")
        self.assertEqual(order.data, {"b": 3, "c": 4})
        self.assertEqual(order.version, 2)
        entries = ChangeLog.objects.filter(path="orders/u1")
        self.assertEqual(entries.count(), 2)
        self.assertEqual(entries[1].op, "updated")

    def test_update_missing_document_raises_not_found(self):
        exc = self.expect_error(
            "not-found", 404, service.update_doc, self.admin, "orders/u-none", {"a": 1}
        )
        self.assertIn("u-none", str(exc))

    def test_update_rejects_malformed_path(self):
        self.expect_error("invalid-argument", 400, service.update_doc, self.admin, "orders", {"a": 1})

    def test_update_denied_for_unapproved_user(self):
        self.set_order("u2", {"status": "open"})

        self.expect_error(
            "permission-denied", 403, service.update_doc, self.pending, "orders/u2", {"status": "closed"}
        )
        self.assertEqual(Order.objects.get(pk="u2").data["status"], "open")
        self.assertEqual(Order.objects.get(pk="u2").version, 1)

    def test_update_subcollection_document(self):
        self.set_order("u3", {"createdBy": self.admin.uid})
        service.set_doc(
            self.admin,
            "orders/u3/attachments/ua1",
            {
                "id": "ua1",
                "associatedRequisitionId": "u3",
                "uploadedByUid": self.admin.uid,
                "fileName": "a.pdf",
                "fileSize": 10,
            },
        )

        service.update_doc(
            self.admin, "orders/u3/attachments/ua1", {"fileName": "b.pdf"}, delete_keys=["fileSize"]
        )

        attachment = OrderAttachment.objects.get(attachment_id="ua1")
        self.assertEqual(attachment.data["fileName"], "b.pdf")
        self.assertNotIn("fileSize", attachment.data)
        entry = ChangeLog.objects.filter(path="orders/u3/attachments/ua1").last()
        self.assertEqual(entry.op, "updated")
        self.assertEqual(entry.parent_id, "u3")

    def test_update_users_profile_document(self):
        service.update_doc(self.sewing, f"users/{self.sewing.uid}", {"displayName": "Sewer"})

        self.sewing.refresh_from_db()
        self.assertTrue(self.sewing.profile_created)
        self.assertEqual(self.sewing.display_name, "Sewer")

    def test_update_users_profile_denied_for_role_change(self):
        self.expect_error(
            "permission-denied",
            403,
            service.update_doc,
            self.pending,
            f"users/{self.pending.uid}",
            {"roles": ["ADMIN"]},
        )
        self.pending.refresh_from_db()
        self.assertEqual(self.pending.roles, ["PENDING"])


# ---------------------------------------------------------------------------
# Deletes: idempotency, cascades, orphans, profile documents
# ---------------------------------------------------------------------------
class DeleteDocTests(ServiceTestCase):
    @staticmethod
    def attachment_data(parent_id: str, user, name: str = "pack.pdf") -> dict:
        return {
            "id": f"a-{parent_id}",
            "associatedRequisitionId": parent_id,
            "uploadedByUid": user.uid,
            "fileName": name,
            "fileSize": 1024,
        }

    def test_delete_existing_document(self):
        self.set_order("d1", {"status": "open"})

        result = service.delete_doc(self.admin, "orders/d1")

        self.assertEqual(result, {"id": "d1", "success": True})
        self.assertFalse(Order.objects.filter(pk="d1").exists())
        entry = ChangeLog.objects.filter(path="orders/d1").last()
        self.assertEqual(entry.op, "deleted")
        self.assertEqual(entry.collection, "orders")

    def test_delete_missing_document_is_idempotent(self):
        result = service.delete_doc(self.admin, "orders/d-none")

        self.assertEqual(result, {"id": "d-none", "success": True})
        self.assertEqual(ChangeLog.objects.filter(path="orders/d-none").count(), 0)

    def test_delete_rejects_malformed_path(self):
        self.expect_error("invalid-argument", 400, service.delete_doc, self.admin, "orders")

    def test_delete_denied_for_planner(self):
        self.set_order("d2", {"status": "open"})

        self.expect_error("permission-denied", 403, service.delete_doc, self.planner, "orders/d2")

        self.assertTrue(Order.objects.filter(pk="d2").exists())

    def test_delete_attachment_document(self):
        self.set_order("d3", {"status": "open"})
        service.set_doc(self.admin, "orders/d3/attachments/da1", self.attachment_data("d3", self.admin))

        service.delete_doc(self.admin, "orders/d3/attachments/da1")

        self.assertFalse(OrderAttachment.objects.filter(attachment_id="da1").exists())
        entry = ChangeLog.objects.filter(path="orders/d3/attachments/da1").last()
        self.assertEqual(entry.op, "deleted")
        self.assertEqual(entry.parent_id, "d3")

    def test_delete_order_cascades_to_attachments(self):
        self.set_order("d4", {"status": "open"})
        service.set_doc(self.admin, "orders/d4/attachments/da2", self.attachment_data("d4", self.admin))

        service.delete_doc(self.admin, "orders/d4")

        self.assertFalse(Order.objects.filter(pk="d4").exists())
        self.assertFalse(
            OrderAttachment.objects.filter(attachment_id="da2").exists(),
            "deleting the parent order must cascade to its subcollection",
        )

    def test_orphan_attachment_outlives_parent_delete_and_can_be_deleted(self):
        # Parent order row never existed: FK stays NULL, id lives in ``data``.
        OrderAttachment.objects.create(
            attachment_id="orphan1",
            data={
                "id": "orphan1",
                "associatedRequisitionId": "ghost-order",
                "fileName": "o.pdf",
            },
        )

        # Deleting the (missing) parent document is a no-op...
        result = service.delete_doc(self.admin, "orders/ghost-order")
        self.assertEqual(result, {"id": "ghost-order", "success": True})
        self.assertTrue(OrderAttachment.objects.filter(attachment_id="orphan1").exists())

        # ...while the orphan itself stays readable and deletable.
        doc = service.read_doc(self.admin, "orders/ghost-order/attachments/orphan1")
        self.assertTrue(doc["exists"])
        service.delete_doc(self.admin, "orders/ghost-order/attachments/orphan1")
        self.assertFalse(OrderAttachment.objects.filter(attachment_id="orphan1").exists())

    def test_delete_users_profile_keeps_credential_row(self):
        service.delete_doc(self.admin, f"users/{self.pending.uid}")

        account = User.objects.get(uid=self.pending.uid)
        self.assertEqual(account.data, {}, "the profile document is cleared")
        self.assertFalse(account.profile_created)
        self.assertTrue(account.is_active, "the credential row survives")
        self.assertFalse(service.read_doc(self.admin, f"users/{self.pending.uid}")["exists"])
        self.assertEqual(ChangeLog.objects.get(path=f"users/{self.pending.uid}").op, "deleted")

    def test_non_admin_cannot_delete_profile_document(self):
        self.expect_error(
            "permission-denied", 403, service.delete_doc, self.pending, f"users/{self.pending.uid}"
        )
        self.assertTrue(User.objects.filter(uid=self.pending.uid, profile_created=True).exists())


# ---------------------------------------------------------------------------
# Batched writes
# ---------------------------------------------------------------------------
class BatchTests(ServiceTestCase):
    def test_batch_applies_set_update_and_delete(self):
        self.set_order("b0", {"status": "open"})

        result = service.commit_batch(
            self.admin,
            [
                {"op": "set", "path": "orders/b1", "data": {"status": "open"}},
                {"op": "update", "path": "orders/b0", "data": {"status": "closed"}},
                {"op": "delete", "path": "orders/b1"},
            ],
        )

        self.assertEqual(result, {"writes": 3})
        order = Order.objects.get(pk="b0")
        self.assertEqual(order.data, {"status": "closed"})
        self.assertEqual(order.version, 2)
        self.assertFalse(Order.objects.filter(pk="b1").exists())
        self.assertEqual(
            [entry.op for entry in ChangeLog.objects.filter(path="orders/b1")],
            ["created", "deleted"],
        )

    def test_batch_rolls_back_everything_on_denied_write(self):
        with self.assertRaises(service.StoreError) as ctx:
            service.commit_batch(
                self.admin,
                [
                    {"op": "set", "path": "orders/b2", "data": {"status": "open"}},
                    {"op": "set", "path": "patternMasters/bad", "data": {"name": "no loginId"}},
                ],
            )

        self.assertEqual(ctx.exception.code, "permission-denied")
        self.assertFalse(
            Order.objects.filter(pk="b2").exists(), "a failed batch must be fully atomic"
        )
        self.assertEqual(ChangeLog.objects.count(), 0)

    def test_batch_rolls_back_when_update_targets_missing_document(self):
        with self.assertRaises(service.StoreError) as ctx:
            service.commit_batch(
                self.admin,
                [
                    {"op": "set", "path": "orders/b3", "data": {"status": "open"}},
                    {"op": "update", "path": "orders/b-ghost", "data": {"status": "x"}},
                ],
            )

        self.assertEqual(ctx.exception.code, "not-found")
        self.assertFalse(Order.objects.filter(pk="b3").exists())

    def test_batch_requires_an_array_of_writes(self):
        exc = self.expect_error(
            "invalid-argument", 400, service.commit_batch, self.admin, {"op": "set"}
        )
        self.assertIn("array", str(exc))

    def test_batch_write_requires_a_path(self):
        exc = self.expect_error(
            "invalid-argument",
            400,
            service.commit_batch,
            self.admin,
            [{"op": "set", "data": {"a": 1}}],
        )
        self.assertIn("path", str(exc))

    def test_batch_rejects_non_object_write_entries(self):
        """A JSON string write entry answers 400, not an ``AttributeError``
        500 — ``apply_write_op`` validates the entry shape first."""
        exc = self.expect_error(
            "invalid-argument", 400, service.commit_batch, self.admin, ["orders/b0"]
        )
        self.assertIn("object", str(exc))

    def test_batch_rejects_unknown_operation(self):
        exc = self.expect_error(
            "invalid-argument",
            400,
            service.commit_batch,
            self.admin,
            [{"op": "increment", "path": "orders/b0", "data": {"a": 1}}],
        )
        self.assertIn("Unknown write operation", str(exc))

    def test_empty_batch_commits_nothing(self):
        self.assertEqual(service.commit_batch(self.admin, []), {"writes": 0})


# ---------------------------------------------------------------------------
# Transactions (optimistic concurrency)
# ---------------------------------------------------------------------------
class TransactionTests(ServiceTestCase):
    def test_transaction_commits_with_matching_versions(self):
        self.set_order("t1", {"status": "open"})
        version = service.read_doc(self.admin, "orders/t1")["version"]

        result = service.commit_transaction(
            self.admin,
            [{"path": "orders/t1", "version": version}],
            [{"op": "set", "path": "orders/t1", "data": {"status": "closed"}, "merge": True}],
        )

        self.assertEqual(result, {"writes": 1})
        order = Order.objects.get(pk="t1")
        self.assertEqual(order.data["status"], "closed")
        self.assertEqual(order.version, 2)
        self.assertEqual(ChangeLog.objects.filter(path="orders/t1").count(), 2)

    def test_transaction_aborts_on_stale_version_and_rolls_back(self):
        self.set_order("t2", {"status": "open"})
        stale = service.read_doc(self.admin, "orders/t2")["version"]
        self.set_order("t2", {"status": "in-progress"})  # bumps the version

        with self.assertRaises(service.StoreError) as ctx:
            service.commit_transaction(
                self.admin,
                [{"path": "orders/t2", "version": stale}],
                [{"op": "set", "path": "orders/t-new", "data": {"status": "new"}}],
            )

        self.assertEqual(ctx.exception.code, "aborted")
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertFalse(Order.objects.filter(pk="t-new").exists())
        self.assertEqual(Order.objects.get(pk="t2").data["status"], "in-progress")

    def test_transaction_aborts_when_version_absent_on_existing_document(self):
        self.set_order("t3", {"status": "open"})

        self.expect_error(
            "aborted",
            409,
            service.commit_transaction,
            self.admin,
            [{"path": "orders/t3", "version": None}],
            [],
        )

    def test_transaction_read_of_missing_document_with_no_version_commits(self):
        result = service.commit_transaction(
            self.admin,
            [{"path": "orders/t-ghost", "version": None}],
            [{"op": "set", "path": "orders/t-ghost", "data": {"status": "new"}}],
        )

        self.assertEqual(result, {"writes": 1})
        self.assertTrue(Order.objects.filter(pk="t-ghost").exists())

    def test_transaction_requires_array_arguments(self):
        self.expect_error("invalid-argument", 400, service.commit_transaction, self.admin, "reads", [])
        self.expect_error("invalid-argument", 400, service.commit_transaction, self.admin, [], "ops")

    def test_transaction_read_path_must_be_a_document_path(self):
        self.expect_error(
            "invalid-argument", 400, service.commit_transaction, self.admin, [{"path": "orders"}], []
        )
        self.expect_error(
            "invalid-argument", 400, service.commit_transaction, self.admin, [{}], []
        )

    def test_transaction_write_authorization_is_enforced(self):
        self.set_order("t4", {"status": "open"})
        version = service.read_doc(self.admin, "orders/t4")["version"]

        self.expect_error(
            "permission-denied",
            403,
            service.commit_transaction,
            self.pending,
            [{"path": "orders/t4", "version": version}],
            [{"op": "set", "path": "orders/t4", "data": {"status": "x"}, "merge": True}],
        )
        self.assertEqual(Order.objects.get(pk="t4").data["status"], "open")
        self.assertEqual(Order.objects.get(pk="t4").version, 1)

    def test_empty_transaction_commits_nothing(self):
        self.assertEqual(service.commit_transaction(self.admin, [], []), {"writes": 0})

    # -- pinned bug fixes ----------------------------------------------------
    def test_transaction_reads_are_permission_checked(self):
        """``commit_transaction`` applies read rules to every read entry,
        exactly like ``read_doc``: a caller who cannot read a document gets
        ``permission-denied`` (403) before the version compare, so forged
        reads cannot be used as an existence/version oracle (409-vs-403)."""
        self.set_order("t5", {"status": "open"})
        version = service.read_doc(self.admin, "orders/t5")["version"]

        self.expect_error(
            "permission-denied",
            403,
            service.commit_transaction,
            self.pending,
            [{"path": "orders/t5", "version": version}],
            [],
        )

    def test_transaction_rejects_non_object_read_entries(self):
        """Read entries are validated as objects: a JSON string entry answers
        Firestore-style ``invalid-argument`` (400) instead of raising
        ``AttributeError`` (HTTP 500). The same validation guards
        ``apply_write_op`` (batch/transaction write entries)."""
        self.expect_error(
            "invalid-argument",
            400,
            service.commit_transaction,
            self.admin,
            ["orders/t1"],
            [],
        )
