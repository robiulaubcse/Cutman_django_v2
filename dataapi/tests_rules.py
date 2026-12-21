"""
Authorization tests for the document API — the Python port of
``firestore.rules`` (rule file at the repository root).

``dataapi.authorization`` is the single choke point every document read and
write passes through, so these tests pin the legacy Firestore semantics
collection by collection:

* read gates: approved users, the ``users`` self/ADMIN rule, the ``test``
  probe, per-document recipient matching for notifications, and the default
  deny for unknown collections;
* create/update/delete whitelists: orders smv/manpower, the per-role cutPlan
  field sets, notification writer fields, roster validation
  (``isValidId`` / ``isValidPatternMaster``);
* the ``users`` anti-self-promotion rule (create only with
  ``roles == ['PENDING']``) and the ``mustChangePassword`` true -> false
  transition;
* the ``orders/{id}/attachments`` subcollection rules, where access also
  depends on the parent order document.

Most cases run through ``service.set_doc`` / ``read_doc`` / ``update_doc`` /
``delete_doc`` — the real entry points the API views use. The rule functions
are called directly only where the service layer cannot express the case:
unknown collection keys, deletes of documents that do not exist, and raw
document shapes (bad ``fileSize`` types, roster documents).
"""
from __future__ import annotations

from types import SimpleNamespace

from django.contrib.auth import get_user_model
from django.test import TestCase

from accounts.rules import MISSING, OWNER_EMAIL
from dataapi import authorization as A
from dataapi import service

User = get_user_model()

PASSWORD = "secret123"

VALID_PATTERN_MASTER = {"name": "Master One", "loginId": "master-one", "active": True}


def make_user(email, roles=None, *, preset=None, view_only=None, **extra):
    """Create a credential row carrying a legacy ``users`` profile document."""
    user = User.objects.create_user(email=email, password=PASSWORD)
    doc = {"uid": user.uid, "email": email}
    if roles is not None:
        doc["roles"] = roles
    if preset is not None:
        doc["rolePreset"] = preset
    if view_only is not None:
        doc["viewOnlyRoles"] = view_only
    doc.update(extra)
    user.data = doc
    user.save()
    return user


def bare_user(email):
    """Registered account without a profile document (userDocExists() == false)."""
    return User.objects.create_user(email=email, password=PASSWORD)


def fake_user(uid, **profile):
    """Plain user object for the pure document-shape helpers (no DB row)."""
    return SimpleNamespace(uid=uid, data=dict(profile))


class RulesTestCase(TestCase):
    """Shared persona roster plus document fixtures for the rule tests."""

    def setUp(self):
        self.admin = make_user("admin@test.local", ["ADMIN"])
        self.owner = make_user(OWNER_EMAIL)
        self.ie = make_user("ie@test.local", ["MERCHANDISER", "STORE"], preset="IE")
        self.merch = make_user("merch@test.local", ["MERCHANDISER"])
        self.planner = make_user("planner@test.local", ["PLANNER"])
        self.cutter = make_user("cutter@test.local", ["CUTTER"])
        self.sewing = make_user(
            "sew@test.local", ["SEWING"], displayName="Sew Master", loginSlug="sew-master"
        )
        self.sewing2 = make_user("sew2@test.local", ["SEWING"], displayName="Other Master")
        self.wash = make_user("wash@test.local", ["WASH"])
        self.finishing = make_user("fin@test.local", ["FINISHING"])
        self.store = make_user("store@test.local", ["STORE"])
        self.trim = make_user("trim@test.local", ["TRIM_ACCES"])
        self.pending = make_user("pending@test.local", ["PENDING"])
        self.guest = make_user("guest@test.local", [], view_only=["STORE"])
        self.master = make_user(
            "master@test.local",
            ["MERCHANDISER"],
            preset="P_MASTER",
            displayName="Master One",
            loginSlug="master-one",
        )
        self.fresh = bare_user("fresh@test.local")

    # -- fixtures (created through the real service entry points) --------
    def make_order(self, doc_id="order-1", **data):
        doc = {"styleCode": "ST-1", "status": "OPEN", "createdBy": self.admin.uid}
        doc.update(data)
        service.set_doc(self.admin, f"orders/{doc_id}", doc)
        return doc_id

    def make_attachment(self, order_id, att_id, **data):
        doc = {
            "associatedRequisitionId": order_id,
            "uploadedByUid": self.admin.uid,
            "fileSize": 1024,
            "fileName": "tech.pdf",
            "associatedOrderCreatedBy": self.admin.uid,
        }
        doc.update(data)
        service.set_doc(self.admin, f"orders/{order_id}/attachments/{att_id}", doc)
        return att_id

    def make_notification(self, doc_id, **data):
        doc = {"recipientUid": self.sewing.uid, "recipientMaster": "Sew Master", "read": False}
        doc.update(data)
        service.set_doc(self.admin, f"notifications/{doc_id}", doc)
        return doc_id

    def make_cutplan(self, doc_id="MRN-1", **data):
        doc = {"status": "DRAFT", "orderId": "order-1"}
        doc.update(data)
        service.set_doc(self.admin, f"cutPlans/{doc_id}", doc)
        return doc_id

    def make_roll(self, doc_id="roll-1", **data):
        doc = {"status": "NEW"}
        doc.update(data)
        service.set_doc(self.admin, f"rolls/{doc_id}", doc)
        return doc_id

    def make_trim(self, doc_id="order-1", **data):
        doc = {"orderId": doc_id}
        doc.update(data)
        service.set_doc(self.admin, f"trims/{doc_id}", doc)
        return doc_id

    def make_feedback(self, doc_id="order-1", **data):
        doc = {"orderId": doc_id, "note": "ok"}
        doc.update(data)
        service.set_doc(self.admin, f"styleFeedbacks/{doc_id}", doc)
        return doc_id

    def make_pattern_master(self, doc_id="pm-1", **data):
        doc = dict(VALID_PATTERN_MASTER)
        doc.update(data)
        service.set_doc(self.admin, f"patternMasters/{doc_id}", doc)
        return doc_id

    # -- assertions -----------------------------------------------------
    def assert_denied(self, fn, *args, **kwargs):
        """Expect a Firestore-style permission-denied from a service call."""
        with self.assertRaises(service.StoreError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, "permission-denied")


class RuleHelperTests(TestCase):
    """Pure rule helpers: equality semantics and roster validation."""

    def test_rules_equality_treats_missing_as_never_equal(self):
        self.assertFalse(A._eq(MISSING, "x"))
        self.assertFalse(A._eq("x", MISSING))
        self.assertFalse(A._eq(None, "x"))
        self.assertTrue(A._eq("x", "x"))
        self.assertTrue(A._eq(None, None))

    def test_lower_equality_guards_missing_and_null(self):
        self.assertTrue(A._lower_eq("Sew Master", "sew master"))
        for left, right in ((MISSING, "x"), ("x", MISSING), (None, "x"), ("x", None)):
            self.assertFalse(A._lower_eq(left, right), (left, right))

    def test_null_or_missing_helper(self):
        self.assertTrue(A._is_null_or_missing(MISSING))
        self.assertTrue(A._is_null_or_missing(None))
        self.assertFalse(A._is_null_or_missing(0))
        self.assertFalse(A._is_null_or_missing(""))

    def test_uid_list_contains_requires_a_list_value(self):
        self.assertTrue(A._uid_list_contains({"ids": ["a", "b"]}, "ids", "b"))
        self.assertFalse(A._uid_list_contains({"ids": ["a"]}, "ids", "z"))
        self.assertFalse(A._uid_list_contains({}, "ids", "a"))
        self.assertFalse(A._uid_list_contains({"ids": "a"}, "ids", "a"))
        self.assertFalse(A._uid_list_contains({"ids": None}, "ids", None))

    def test_profile_helper_reads_the_raw_users_document(self):
        self.assertEqual(A._profile(None), {})
        self.assertEqual(A._profile(fake_user("u1", displayName="A")), {"displayName": "A"})
        self.assertEqual(A._profile(SimpleNamespace(uid="u2", data=None)), {})

    def test_display_name_helper_defaults_to_empty_string(self):
        self.assertEqual(A._display_name(None), "")
        self.assertEqual(A._display_name(fake_user("u1")), "")
        self.assertEqual(A._display_name(fake_user("u1", displayName="Ada")), "Ada")

    def test_is_valid_id_matches_the_rules_pattern(self):
        self.assertTrue(A.is_valid_id("abc-123_X"))
        self.assertTrue(A.is_valid_id("a"))
        self.assertTrue(A.is_valid_id("x" * 128))
        self.assertFalse(A.is_valid_id(""))
        self.assertFalse(A.is_valid_id("has space"))
        self.assertFalse(A.is_valid_id("path/slash"))
        self.assertFalse(A.is_valid_id(None))
        self.assertFalse(A.is_valid_id("x" * 129))

    def test_pattern_master_document_accepts_valid_shapes(self):
        self.assertTrue(A.is_valid_pattern_master(dict(VALID_PATTERN_MASTER)))
        full = dict(VALID_PATTERN_MASTER, uid="u1", aliases=["m1"], createdAt="t", updatedAt="t")
        self.assertTrue(A.is_valid_pattern_master(full))
        self.assertTrue(
            A.is_valid_pattern_master(dict(VALID_PATTERN_MASTER, uid=None, aliases=[]))
        )

    def test_pattern_master_document_rejects_wrong_key_sets(self):
        self.assertFalse(A.is_valid_pattern_master(["not", "a", "dict"]))
        # required key missing -> hasAll fails
        self.assertFalse(A.is_valid_pattern_master({"name": "A", "loginId": "a"}))
        # unexpected key -> hasOnly fails
        self.assertFalse(A.is_valid_pattern_master(dict(VALID_PATTERN_MASTER, extra=1)))

    def test_pattern_master_document_rejects_bad_field_types(self):
        base = dict(VALID_PATTERN_MASTER)
        self.assertFalse(A.is_valid_pattern_master(dict(base, name="")))
        self.assertFalse(A.is_valid_pattern_master(dict(base, name=7)))
        self.assertFalse(A.is_valid_pattern_master(dict(base, loginId="")))
        self.assertFalse(A.is_valid_pattern_master(dict(base, loginId=None)))
        self.assertFalse(A.is_valid_pattern_master(dict(base, active="yes")))
        self.assertFalse(A.is_valid_pattern_master(dict(base, uid=7)))
        self.assertFalse(A.is_valid_pattern_master(dict(base, uid="x" * 129)))

    def test_pattern_master_document_rejects_bad_lists_and_timestamps(self):
        base = dict(VALID_PATTERN_MASTER)
        self.assertFalse(A.is_valid_pattern_master(dict(base, aliases="not-a-list")))
        self.assertFalse(A.is_valid_pattern_master(dict(base, aliases=list("abcdefghijk"))))
        self.assertFalse(A.is_valid_pattern_master(dict(base, aliases=[1])))
        self.assertFalse(A.is_valid_pattern_master(dict(base, createdAt=7)))
        self.assertFalse(A.is_valid_pattern_master(dict(base, createdAt="x" * 65)))
        self.assertFalse(A.is_valid_pattern_master(dict(base, updatedAt=7)))
        self.assertFalse(A.is_valid_pattern_master(dict(base, updatedAt="x" * 65)))


class ReadRuleTests(RulesTestCase):
    """``allow read`` per collection (firestore.rules sections 1-8)."""

    def setUp(self):
        super().setUp()
        self.order_id = self.make_order()
        self.make_roll()
        self.make_trim()
        self.make_cutplan()
        self.make_feedback()
        self.make_pattern_master()

    def test_anonymous_read_is_denied(self):
        self.assert_denied(service.read_doc, None, f"orders/{self.order_id}")
        self.assertFalse(A.can_read(None, "orders", self.order_id, {}))

    def test_users_read_is_own_document_or_admin(self):
        doc = service.read_doc(self.merch, f"users/{self.merch.uid}")
        self.assertTrue(doc["exists"])
        self.assert_denied(service.read_doc, self.merch, f"users/{self.admin.uid}")
        doc = service.read_doc(self.admin, f"users/{self.merch.uid}")
        self.assertTrue(doc["exists"])

    def test_test_collection_is_readable_when_signed_in(self):
        self.assertTrue(A.can_read(self.merch, "test", "connection", None))
        doc = service.read_doc(self.merch, "test/connection")
        self.assertFalse(doc["exists"])  # allowed read of a missing probe doc
        self.assertFalse(A.can_read(None, "test", "connection", None))

    def test_pattern_masters_require_an_approved_user(self):
        self.assertTrue(A.can_read(self.merch, "patternMasters", "pm-1", {}))
        self.assertFalse(A.can_read(self.pending, "patternMasters", "pm-1", {}))
        self.assertTrue(service.read_doc(self.guest, "patternMasters/pm-1")["exists"])
        self.assert_denied(service.read_doc, self.pending, "patternMasters/pm-1")

    def test_approved_users_read_domain_collections(self):
        paths = [
            f"orders/{self.order_id}",
            "rolls/roll-1",
            "trims/order-1",
            "cutPlans/MRN-1",
            "styleFeedbacks/order-1",
        ]
        for path in paths:
            self.assertTrue(service.read_doc(self.merch, path)["exists"], path)
            # view-only Guest roles count as approved readers
            self.assertTrue(service.read_doc(self.guest, path)["exists"], path)
            self.assert_denied(service.read_doc, self.pending, path)
            self.assert_denied(service.read_doc, self.fresh, path)

    def test_missing_document_read_is_still_gated_by_the_collection_rule(self):
        doc = service.read_doc(self.merch, "orders/no-such-order")
        self.assertFalse(doc["exists"])
        self.assert_denied(service.read_doc, self.pending, "orders/no-such-order")

    def test_unknown_collection_default_denies_read(self):
        self.assertFalse(A.can_read(self.merch, "changeLogs", "1", {"x": 1}))
        self.assertFalse(A.can_read(self.admin, "changeLogs", "1", None))


class NotificationRuleTests(RulesTestCase):
    """``notifications`` — recipient matching for masters, role gates for the rest."""

    def setUp(self):
        super().setUp()
        self.by_uid = self.make_notification("notif-by-uid")
        self.by_name = self.make_notification(
            "notif-by-name", recipientUid="nobody", recipientMaster="master one"
        )
        self.by_slug = self.make_notification(
            "notif-by-slug", recipientUid="nobody", recipientMaster="MASTER-ONE"
        )
        self.unowned = self.make_notification(
            "notif-unowned", recipientUid="nobody", recipientMaster="Nobody"
        )

    # -- _notif_recipient_match (read + update branches) ----------------
    def test_recipient_match_requires_a_user_and_a_document(self):
        self.assertFalse(A._notif_recipient_match(None, {"recipientUid": "u"}))
        self.assertFalse(A._notif_recipient_match(self.sewing, None))

    def test_recipient_match_by_uid(self):
        self.assertTrue(A._notif_recipient_match(self.sewing, {"recipientUid": self.sewing.uid}))
        self.assertFalse(
            A._notif_recipient_match(self.sewing2, {"recipientUid": self.sewing.uid})
        )

    def test_recipient_match_needs_an_existing_profile_for_name_matching(self):
        # userDocExists() guard: a bare account never matches on recipientMaster.
        self.assertFalse(A._notif_recipient_match(self.fresh, {"recipientMaster": "Fresh"}))

    def test_recipient_match_by_display_name_exact_and_case_insensitive(self):
        self.assertTrue(A._notif_recipient_match(self.sewing, {"recipientMaster": "Sew Master"}))
        self.assertTrue(A._notif_recipient_match(self.sewing, {"recipientMaster": "sew master"}))
        self.assertTrue(A._notif_recipient_match(self.sewing, {"recipientMaster": "SEW MASTER"}))

    def test_recipient_match_by_login_slug(self):
        self.assertTrue(A._notif_recipient_match(self.sewing, {"recipientMaster": "SEW-MASTER"}))

    def test_recipient_match_never_matches_without_a_name_or_uid(self):
        # Profile without displayName/loginSlug: guarded lower() branches fail.
        no_names = fake_user("u9", roles=[])
        self.assertFalse(A._notif_recipient_match(no_names, {"recipientMaster": "X"}))
        self.assertFalse(A._notif_recipient_match(self.sewing, {"recipientMaster": None}))
        self.assertFalse(A._notif_recipient_match(self.sewing, {}))

    # -- read rules ------------------------------------------------------
    def test_admin_and_ie_read_every_notification(self):
        for user in (self.admin, self.ie, self.owner):
            self.assertTrue(
                service.read_doc(user, f"notifications/{self.unowned}")["exists"], user.email
            )

    def test_non_master_merchandiser_and_planner_read_notifications(self):
        for user in (self.merch, self.planner):
            self.assertTrue(service.read_doc(user, f"notifications/{self.unowned}")["exists"])

    def test_sewing_users_read_only_recipient_notifications(self):
        self.assertTrue(service.read_doc(self.sewing, f"notifications/{self.by_uid}")["exists"])
        self.assert_denied(service.read_doc, self.sewing2, f"notifications/{self.by_uid}")

    def test_other_department_roles_cannot_read_notifications(self):
        for user in (self.wash, self.store, self.cutter):
            self.assert_denied(service.read_doc, user, f"notifications/{self.by_uid}")

    def test_pattern_master_reads_only_notifications_addressed_to_them(self):
        self.assertTrue(service.read_doc(self.master, f"notifications/{self.by_name}")["exists"])
        self.assertTrue(service.read_doc(self.master, f"notifications/{self.by_slug}")["exists"])
        self.assert_denied(service.read_doc, self.master, f"notifications/{self.unowned}")

    # -- create rules ----------------------------------------------------
    def test_notification_create_rule(self):
        for user in (self.merch, self.planner, self.admin, self.ie):
            service.set_doc(
                user, f"notifications/create-{user.uid}", {"recipientUid": "x", "read": False}
            )
        for user in (self.master, self.store, self.wash):
            self.assert_denied(
                service.set_doc, user, f"notifications/create-{user.uid}", {"recipientUid": "x"}
            )

    # -- update rules ----------------------------------------------------
    def test_notification_update_rule(self):
        # ADMIN / IE / non-master MERCHANDISER / PLANNER manage notifications.
        service.update_doc(self.admin, f"notifications/{self.unowned}", {"read": True})
        service.update_doc(self.ie, f"notifications/{self.unowned}", {"read": True})
        service.update_doc(self.merch, f"notifications/{self.unowned}", {"read": True})
        service.update_doc(self.planner, f"notifications/{self.unowned}", {"read": True})
        # SEWING may only touch the writer fields of their own notifications.
        service.update_doc(
            self.sewing, f"notifications/{self.by_uid}", {"read": True, "readAt": "t"}
        )
        self.assert_denied(
            service.update_doc, self.sewing, f"notifications/{self.by_uid}", {"recipientUid": "x"}
        )
        self.assert_denied(
            service.update_doc, self.sewing2, f"notifications/{self.by_uid}", {"read": True}
        )
        # P_MASTER preset users follow the same recipient rule.
        service.update_doc(self.master, f"notifications/{self.by_name}", {"read": True})
        self.assert_denied(
            service.update_doc, self.master, f"notifications/{self.unowned}", {"read": True}
        )
        # Everyone else is denied outright.
        self.assert_denied(
            service.update_doc, self.store, f"notifications/{self.by_uid}", {"read": True}
        )
        self.assert_denied(
            service.update_doc, self.wash, f"notifications/{self.by_uid}", {"read": True}
        )

    # -- delete rules ----------------------------------------------------
    def test_notification_delete_rule(self):
        # Each delete needs its own document: deleteDoc is idempotent and a
        # missing document succeeds without consulting the rules at all.
        for i, user in enumerate((self.merch, self.planner, self.admin, self.ie)):
            doc_id = self.make_notification(f"notif-del-ok-{i}")
            service.delete_doc(user, f"notifications/{doc_id}")
        for i, user in enumerate((self.master, self.store, self.wash)):
            doc_id = self.make_notification(f"notif-del-deny-{i}")
            self.assert_denied(service.delete_doc, user, f"notifications/{doc_id}")


class SubcollectionAttachmentTests(RulesTestCase):
    """``orders/{orderId}/attachments`` — parent-dependent subcollection rules."""

    def setUp(self):
        super().setUp()
        # Parent orders: created by admin / by the merchandiser / granting the
        # merchandiser explicitly / allocated to a pattern master.
        self.order_id = self.make_order()
        self.merch_order_id = self.make_order("order-merch", createdBy=self.merch.uid)
        self.auth_order_id = self.make_order(
            "order-auth", authorizedMerchandiserIds=[self.merch.uid]
        )
        self.alloc_order_id = self.make_order("order-alloc", allocatedMaster="Sew Master")
        # Attachment documents (all written by ADMIN so the create rule passes).
        self.admin_att = self.make_attachment(self.order_id, "att-admin")
        self.merch_att = self.make_attachment(
            self.order_id, "att-merch", associatedOrderCreatedBy=self.merch.uid
        )
        self.auth_att = self.make_attachment(
            self.order_id, "att-auth", authorizedMerchandiserIds=[self.merch.uid]
        )
        self.parent_att = self.make_attachment(
            self.merch_order_id, "att-parent", associatedOrderCreatedBy="someone-else"
        )
        self.sew_att = self.make_attachment(
            self.order_id, "att-sew", associatedMasterUid=self.sewing.uid
        )
        self.name_att = self.make_attachment(
            self.order_id, "att-name", associatedMasterName="Sew Master"
        )
        self.lower_att = self.make_attachment(
            self.order_id, "att-lower", associatedMasterName="sew master"
        )
        self.alloc_att = self.make_attachment(
            self.alloc_order_id, "att-alloc", associatedMasterName="Nobody"
        )
        self.pm_att = self.make_attachment(
            self.order_id, "att-pm", associatedMasterName="Master One"
        )

    def att_path(self, order_id, att_id):
        return f"orders/{order_id}/attachments/{att_id}"

    # -- helper predicates ------------------------------------------------
    def test_merchandiser_access_helper(self):
        data = {"associatedOrderCreatedBy": self.merch.uid}
        self.assertFalse(A._attachment_merchandiser_access(None, data, None))
        self.assertFalse(A._attachment_merchandiser_access(self.sewing, data, None))
        self.assertTrue(A._attachment_merchandiser_access(self.merch, data, None))
        self.assertTrue(
            A._attachment_merchandiser_access(
                self.merch, {"authorizedMerchandiserIds": [self.merch.uid]}, None
            )
        )
        self.assertTrue(
            A._attachment_merchandiser_access(self.merch, {}, {"createdBy": self.merch.uid})
        )
        self.assertFalse(
            A._attachment_merchandiser_access(
                self.merch, {"associatedOrderCreatedBy": "someone-else"}, {"createdBy": "other"}
            )
        )

    def test_master_access_helper(self):
        data = {"associatedMasterUid": self.sewing.uid}
        self.assertFalse(A._attachment_master_access(None, data, None))
        self.assertFalse(A._attachment_master_access(self.merch, data, None))
        self.assertFalse(A._attachment_master_access(self.fresh, data, None))
        self.assertTrue(A._attachment_master_access(self.sewing, data, None))
        self.assertTrue(
            A._attachment_master_access(
                self.sewing, {"associatedMasterName": "Sew Master"}, None
            )
        )
        self.assertTrue(
            A._attachment_master_access(
                self.sewing, {"associatedMasterName": "sew master"}, None
            )
        )
        self.assertTrue(
            A._attachment_master_access(
                self.sewing,
                {"associatedMasterName": "Nobody"},
                {"allocatedMaster": "Sew Master"},
            )
        )
        self.assertFalse(
            A._attachment_master_access(
                self.sewing, {"associatedMasterName": "Nobody"}, {"allocatedMaster": "Other"}
            )
        )

    # -- read rules -------------------------------------------------------
    def test_admin_and_ie_read_every_attachment(self):
        for user in (self.admin, self.ie, self.owner):
            for att in (self.admin_att, self.sew_att):
                self.assertTrue(
                    service.read_doc(user, self.att_path(self.order_id, att))["exists"],
                    (user.email, att),
                )

    def test_merchandiser_reads_created_authorized_and_parent_owned(self):
        for order_id, att in (
            (self.order_id, self.merch_att),
            (self.order_id, self.auth_att),
            (self.merch_order_id, self.parent_att),
        ):
            self.assertTrue(
                service.read_doc(self.merch, self.att_path(order_id, att))["exists"], att
            )
        self.assert_denied(
            service.read_doc, self.merch, self.att_path(self.order_id, self.admin_att)
        )

    def test_sewing_and_pattern_masters_read_assigned_attachments(self):
        for att in (self.sew_att, self.name_att, self.lower_att):
            self.assertTrue(
                service.read_doc(self.sewing, self.att_path(self.order_id, att))["exists"], att
            )
        self.assertTrue(
            service.read_doc(
                self.sewing, self.att_path(self.alloc_order_id, self.alloc_att)
            )["exists"]
        )
        self.assertTrue(
            service.read_doc(self.master, self.att_path(self.order_id, self.pm_att))["exists"]
        )
        self.assert_denied(
            service.read_doc, self.sewing2, self.att_path(self.order_id, self.sew_att)
        )
        self.assert_denied(
            service.read_doc, self.master, self.att_path(self.order_id, self.admin_att)
        )

    def test_unrelated_users_cannot_read_attachments(self):
        for user in (self.wash, self.store, self.fresh, self.pending):
            self.assert_denied(
                service.read_doc, user, self.att_path(self.order_id, self.admin_att)
            )

    # -- create rules -----------------------------------------------------
    def test_attachment_create_field_validation(self):
        base = {
            "associatedRequisitionId": self.merch_order_id,
            "uploadedByUid": self.merch.uid,
            "fileSize": 1024,
        }
        # Wrong parent id / wrong uploader.
        bad_parent = dict(base, associatedRequisitionId="order-1")
        self.assert_denied(
            service.set_doc, self.merch,
            self.att_path(self.merch_order_id, "att-bad-parent"), bad_parent,
        )
        self.assert_denied(
            service.set_doc, self.merch,
            self.att_path(self.merch_order_id, "att-bad-uploader"),
            dict(base, uploadedByUid=self.admin.uid),
        )
        # fileSize: non-numeric and booleans never count, range is (0, 25 MiB].
        self.assertFalse(
            A.can_create(
                self.merch, "attachments", "att-x", dict(base, fileSize="1024"),
                self.merch_order_id, {"createdBy": self.merch.uid},
            )
        )
        self.assertFalse(
            A.can_create(
                self.merch, "attachments", "att-x", dict(base, fileSize=True),
                self.merch_order_id, {"createdBy": self.merch.uid},
            )
        )
        self.assertFalse(
            A.can_create(
                self.merch, "attachments", "att-x", dict(base, fileSize=0),
                self.merch_order_id, {"createdBy": self.merch.uid},
            )
        )
        self.assertFalse(
            A.can_create(
                self.merch, "attachments", "att-x", dict(base, fileSize=26214401),
                self.merch_order_id, {"createdBy": self.merch.uid},
            )
        )
        # Boundary value is allowed.
        service.set_doc(
            self.merch, self.att_path(self.merch_order_id, "att-max"),
            dict(base, fileSize=26214400),
        )

    def test_attachment_create_role_gates(self):
        good = {
            "associatedRequisitionId": self.order_id,
            "uploadedByUid": self.merch.uid,
            "fileSize": 1024,
        }
        # ADMIN / IE bypass the parent checks.
        service.set_doc(
            self.admin, self.att_path(self.order_id, "att-by-admin"),
            dict(good, uploadedByUid=self.admin.uid),
        )
        service.set_doc(
            self.ie, self.att_path(self.order_id, "att-by-ie"),
            dict(good, uploadedByUid=self.ie.uid),
        )
        # MERCHANDISER only through own / authorized parent orders.
        service.set_doc(
            self.merch, self.att_path(self.merch_order_id, "att-merch-new"),
            dict(good, associatedRequisitionId=self.merch_order_id),
        )
        service.set_doc(
            self.merch, self.att_path(self.auth_order_id, "att-auth-new"),
            dict(good, associatedRequisitionId=self.auth_order_id),
        )
        self.assert_denied(
            service.set_doc, self.merch, self.att_path(self.order_id, "att-unrelated"), good
        )
        # Other roles and profile-less users are denied.
        self.assert_denied(
            service.set_doc, self.sewing, self.att_path(self.order_id, "att-sew-new"),
            dict(good, uploadedByUid=self.sewing.uid),
        )
        self.assert_denied(
            service.set_doc, self.fresh, self.att_path(self.order_id, "att-fresh"),
            dict(good, uploadedByUid=self.fresh.uid),
        )
        # Parent order must exist for the merchandiser branch.
        self.assert_denied(
            service.set_doc, self.merch, self.att_path("order-missing", "att-orphan"),
            dict(good, associatedRequisitionId="order-missing"),
        )
        service.set_doc(
            self.admin, self.att_path("order-missing", "att-orphan-admin"),
            dict(good, associatedRequisitionId="order-missing", uploadedByUid=self.admin.uid),
        )

    # -- update / delete rules --------------------------------------------
    def test_attachment_update_rule(self):
        for user in (self.admin, self.ie, self.merch, self.planner, self.owner):
            service.update_doc(
                user, self.att_path(self.order_id, self.admin_att), {"fileName": "next.pdf"}
            )
        self.assert_denied(
            service.update_doc, self.wash, self.att_path(self.order_id, self.admin_att),
            {"fileName": "nope.pdf"},
        )

    def test_attachment_delete_rule(self):
        # Each delete needs its own document: deleteDoc on a missing document
        # is a no-op that never consults the rules at all.
        ok_cases = [
            (self.admin, self.order_id, {}),
            (self.ie, self.order_id, {}),
            (self.merch, self.order_id, {"associatedOrderCreatedBy": self.merch.uid}),
            (self.merch, self.order_id, {"authorizedMerchandiserIds": [self.merch.uid]}),
        ]
        for i, (user, order_id, extra) in enumerate(ok_cases):
            doc_id = self.make_attachment(order_id, f"att-del-ok-{i}", **extra)
            service.delete_doc(user, self.att_path(order_id, doc_id))
        deny_cases = [
            (self.merch, {"associatedOrderCreatedBy": "someone-else"}),
            # owning the parent order grants read/create, never delete
            (self.merch, {}),
            (self.sewing, {"associatedMasterUid": self.sewing.uid}),
            (self.wash, {}),
        ]
        for i, (user, extra) in enumerate(deny_cases):
            doc_id = self.make_attachment(self.merch_order_id, f"att-del-deny-{i}", **extra)
            self.assert_denied(service.delete_doc, user, self.att_path(self.merch_order_id, doc_id))


class CreateRuleTests(RulesTestCase):
    """``allow create`` for the top-level collections."""

    def test_anonymous_create_is_denied(self):
        self.assert_denied(service.set_doc, None, "orders/anon", {"styleCode": "X"})
        self.assertFalse(A.can_create(None, "orders", "anon", {}))

    def test_order_create_role_gate(self):
        # Not MERCHANDISER/ADMIN/IE -> denied outright.
        self.assert_denied(
            service.set_doc, self.store, "orders/by-store", {"styleCode": "S"}
        )
        self.assert_denied(
            service.set_doc, self.fresh, "orders/by-fresh", {"styleCode": "S"}
        )
        self.assertFalse(
            A.can_create(self.planner, "orders", "by-planner", {"styleCode": "S"})
        )

    def test_order_create_admin_and_ie_full_access(self):
        service.set_doc(self.admin, "orders/by-admin", {"styleCode": "S", "smv": 12})
        service.set_doc(
            self.ie, "orders/by-ie", {"styleCode": "S", "smv": 12, "manpower": 3}
        )
        self.assertTrue(service.read_doc(self.admin, "orders/by-admin")["exists"])
        self.assertTrue(service.read_doc(self.admin, "orders/by-ie")["exists"])

    def test_order_create_blocks_smv_and_manpower_for_merchandiser(self):
        service.set_doc(self.merch, "orders/by-merch", {"styleCode": "S"})
        service.set_doc(self.merch, "orders/by-merch-null", {"styleCode": "S", "smv": None})
        # manpower is evaluated once smv passes (null/missing)
        self.assert_denied(
            service.set_doc, self.merch, "orders/by-merch-manpower",
            {"styleCode": "S", "manpower": 3},
        )
        self.assert_denied(
            service.set_doc, self.merch, "orders/by-merch-smv", {"styleCode": "S", "smv": 5}
        )

    def test_pattern_master_roster_create_validation(self):
        service.set_doc(
            self.admin, "patternMasters/pm-admin", dict(VALID_PATTERN_MASTER)
        )
        service.set_doc(self.ie, "patternMasters/pm-ie", dict(VALID_PATTERN_MASTER))
        # wrong document id
        self.assert_denied(
            service.set_doc, self.admin, "patternMasters/bad id",
            dict(VALID_PATTERN_MASTER),
        )
        # invalid roster document
        self.assert_denied(
            service.set_doc, self.admin, "patternMasters/pm-bad", {"name": "X"}
        )
        # role gate
        self.assert_denied(
            service.set_doc, self.merch, "patternMasters/pm-merch",
            dict(VALID_PATTERN_MASTER),
        )
        self.assertFalse(
            A.can_create(
                self.merch, "patternMasters", "pm-x", dict(VALID_PATTERN_MASTER)
            )
        )

    def test_roll_create_rules(self):
        for i, role in enumerate(("STORE", "FABRIC_ISSUE", "PLANNER", "CUTTER")):
            user = make_user(f"roll-{i}@test.local", [role])
            service.set_doc(user, f"rolls/roll-by-{i}", {"status": "NEW"})
        service.set_doc(self.admin, "rolls/roll-by-admin", {"status": "NEW"})
        service.set_doc(self.ie, "rolls/roll-by-ie", {"status": "NEW"})
        self.assert_denied(service.set_doc, self.wash, "rolls/roll-by-wash", {"status": "NEW"})
        self.assert_denied(service.set_doc, self.fresh, "rolls/roll-by-fresh", {"status": "NEW"})

    def test_trim_create_rules(self):
        service.set_doc(self.trim, "trims/order-1", {"orderId": "order-1"})
        service.set_doc(self.admin, "trims/order-2", {"orderId": "order-2"})
        service.set_doc(self.ie, "trims/order-3", {"orderId": "order-3"})
        self.assert_denied(service.set_doc, self.store, "trims/order-4", {"orderId": "order-4"})
        self.assertFalse(A.can_create(self.planner, "trims", "order-5", {"orderId": "order-5"}))

    def test_cutplan_create_rules(self):
        service.set_doc(self.planner, "cutPlans/MRN-P", {"status": "DRAFT"})
        service.set_doc(self.admin, "cutPlans/MRN-A", {"status": "DRAFT"})
        service.set_doc(self.ie, "cutPlans/MRN-I", {"status": "DRAFT"})
        self.assert_denied(
            service.set_doc, self.cutter, "cutPlans/MRN-C", {"status": "DRAFT"}
        )

    def test_style_feedback_create_rules(self):
        service.set_doc(self.admin, "styleFeedbacks/order-1", {"orderId": "order-1"})
        service.set_doc(self.ie, "styleFeedbacks/order-2", {"orderId": "order-2"})
        # MERCHANDISER without the P_MASTER preset may write feedback
        service.set_doc(
            self.merch, "styleFeedbacks/order-3", {"orderId": "order-3", "note": "ok"}
        )
        self.assert_denied(
            service.set_doc, self.master, "styleFeedbacks/order-4",
            {"orderId": "order-4", "note": "ok"},
        )
        self.assert_denied(
            service.set_doc, self.store, "styleFeedbacks/order-5",
            {"orderId": "order-5", "note": "ok"},
        )
        self.assertFalse(
            A.can_create(self.fresh, "styleFeedbacks", "order-6", {"orderId": "order-6"})
        )

    def test_unknown_collection_and_test_doc_default_deny_create(self):
        # ``test`` has no write rule in firestore.rules.
        self.assert_denied(service.set_doc, self.admin, "test/connection", {"ok": True})
        self.assertFalse(A.can_create(self.admin, "changeLogs", "1", {"x": 1}))
        self.assertFalse(A.can_create(self.merch, "test", "connection", {"ok": True}))


class UpdateRuleTests(RulesTestCase):
    """``allow update`` (setDoc-replace / setDoc-merge / updateDoc)."""

    def setUp(self):
        super().setUp()
        self.order_id = self.make_order()
        self.make_roll()
        self.make_trim()
        self.make_cutplan()
        self.make_feedback()
        self.make_pattern_master()

    def test_anonymous_update_is_denied(self):
        self.assert_denied(
            service.update_doc, None, f"orders/{self.order_id}", {"status": "X"}
        )
        self.assertFalse(A.can_update(None, "orders", self.order_id, {}, {}))

    def test_pattern_master_roster_update_validation(self):
        service.update_doc(self.admin, "patternMasters/pm-1", {"active": False})
        service.update_doc(self.ie, "patternMasters/pm-1", {"active": True})
        self.assert_denied(
            service.update_doc, self.admin, "patternMasters/pm-1", {"active": "yes"}
        )
        self.assert_denied(
            service.update_doc, self.merch, "patternMasters/pm-1", {"active": False}
        )
        self.assertFalse(
            A.can_update(
                self.admin, "patternMasters", "bad id", VALID_PATTERN_MASTER,
                VALID_PATTERN_MASTER,
            )
        )

    def test_order_update_admin_and_ie_full_access(self):
        service.update_doc(self.admin, f"orders/{self.order_id}", {"smv": 12})
        service.update_doc(self.ie, f"orders/{self.order_id}", {"manpower": 3})

    def test_order_update_merchandiser_cannot_touch_smv_or_manpower(self):
        service.update_doc(self.merch, f"orders/{self.order_id}", {"notes": "ok"})
        self.assert_denied(
            service.update_doc, self.merch, f"orders/{self.order_id}", {"smv": 1}
        )
        self.assert_denied(
            service.update_doc, self.merch, f"orders/{self.order_id}", {"manpower": 1}
        )

    def test_order_update_planner_and_sewing_scoped_fields(self):
        service.update_doc(
            self.planner, f"orders/{self.order_id}", {"allocatedMaster": "Sew Master"}
        )
        service.update_doc(
            self.sewing, f"orders/{self.order_id}", {"sewingStartDate": "2026-01-01"}
        )
        # fields outside the hasOnly whitelist are rejected
        self.assert_denied(
            service.update_doc, self.planner, f"orders/{self.order_id}", {"styleCode": "T"}
        )
        self.assert_denied(
            service.update_doc, self.sewing, f"orders/{self.order_id}", {"styleCode": "T"}
        )
        # roles outside the rule are rejected
        self.assert_denied(
            service.update_doc, self.wash, f"orders/{self.order_id}", {"notes": "x"}
        )

    def test_roll_update_rules(self):
        service.update_doc(self.store, "rolls/roll-1", {"status": "RECEIVED"})
        service.update_doc(self.ie, "rolls/roll-1", {"status": "ISSUED"})
        self.assert_denied(
            service.update_doc, self.wash, "rolls/roll-1", {"status": "NOPE"}
        )

    def test_trim_update_rules(self):
        service.update_doc(self.trim, "trims/order-1", {"note": "ok"})
        service.update_doc(self.admin, "trims/order-1", {"note": "admin"})
        self.assert_denied(
            service.update_doc, self.planner, "trims/order-1", {"note": "nope"}
        )

    def test_cutplan_update_role_whitelists(self):
        service.update_doc(self.admin, "cutPlans/MRN-1", {"status": "PLANNED"})
        service.update_doc(self.ie, "cutPlans/MRN-1", {"status": "PLANNED"})
        # PLANNER: whitelisted fields + status in [PLANNED, CANCELLED]
        service.update_doc(
            self.planner, "cutPlans/MRN-1", {"markerRatio": 1.5, "status": "PLANNED"}
        )
        self.assert_denied(
            service.update_doc, self.planner, "cutPlans/MRN-1",
            {"markerRatio": 1.5, "status": "DRAFT"},
        )
        self.assert_denied(
            service.update_doc, self.planner, "cutPlans/MRN-1", {"styleCode": "T"}
        )
        # CUTTER / SEWING / WASH / FINISHING field whitelists
        service.update_doc(
            self.cutter, "cutPlans/MRN-1", {"status": "CUTTING", "completedAt": "t"}
        )
        service.update_doc(self.sewing, "cutPlans/MRN-1", {"sewingStatus": "RUNNING"})
        service.update_doc(self.wash, "cutPlans/MRN-1", {"washStatus": "DONE"})
        service.update_doc(
            self.finishing, "cutPlans/MRN-1", {"finishingStatus": "DONE"}
        )
        # a field outside a role's whitelist is rejected
        self.assert_denied(
            service.update_doc, self.cutter, "cutPlans/MRN-1", {"sewingStatus": "X"}
        )
        # a role with no cutPlan write rule at all is rejected
        self.assert_denied(
            service.update_doc, self.store, "cutPlans/MRN-1", {"status": "PLANNED"}
        )

    def test_style_feedback_update_rules(self):
        service.update_doc(self.admin, "styleFeedbacks/order-1", {"note": "admin"})
        service.update_doc(self.merch, "styleFeedbacks/order-1", {"note": "merch"})
        self.assert_denied(
            service.update_doc, self.master, "styleFeedbacks/order-1", {"note": "pm"}
        )
        self.assert_denied(
            service.update_doc, self.store, "styleFeedbacks/order-1", {"note": "store"}
        )

    def test_unknown_collection_default_denies_update(self):
        self.assertFalse(A.can_update(self.admin, "changeLogs", "1", {"x": 1}, {"x": 2}))
        self.assertFalse(A.can_update(self.merch, "test", "connection", {}, {}))


class DeleteRuleTests(RulesTestCase):
    """``allow delete`` per collection."""

    def setUp(self):
        super().setUp()
        self.order_id = self.make_order()
        self.make_pattern_master()

    def test_anonymous_delete_is_denied(self):
        self.assert_denied(service.delete_doc, None, f"orders/{self.order_id}")
        self.assertFalse(A.can_delete(None, "orders", self.order_id, {}))

    def test_test_doc_delete_is_default_denied(self):
        self.assertFalse(A.can_delete(self.admin, "test", "connection", {"ok": True}))

    def test_delete_of_missing_document_treats_data_as_empty(self):
        # The service short-circuits missing documents; the rule itself still
        # has to evaluate with data=None -> {} (line 514-515).
        self.assertTrue(A.can_delete(self.merch, "orders", "nope", None))
        self.assertFalse(A.can_delete(self.fresh, "orders", "nope", None))

    def test_pattern_master_delete_rules(self):
        service.delete_doc(self.admin, "patternMasters/pm-1")
        self.make_pattern_master("pm-2")
        service.delete_doc(self.ie, "patternMasters/pm-2")
        self.assertFalse(
            A.can_delete(self.admin, "patternMasters", "bad id", dict(VALID_PATTERN_MASTER))
        )
        self.make_pattern_master("pm-3")
        self.assert_denied(service.delete_doc, self.merch, "patternMasters/pm-3")

    def test_order_delete_rules(self):
        for i, user in enumerate((self.merch, self.ie, self.admin)):
            doc_id = self.make_order(f"order-del-ok-{i}")
            service.delete_doc(user, f"orders/{doc_id}")
        doc_id = self.make_order("order-del-deny")
        self.assert_denied(service.delete_doc, self.store, f"orders/{doc_id}")

    def test_roll_delete_rules(self):
        # MERCHANDISER may cascade-delete rolls (unlike create).
        for i, user in enumerate((self.store, self.merch, self.ie, self.admin)):
            doc_id = self.make_roll(f"roll-del-ok-{i}")
            service.delete_doc(user, f"rolls/{doc_id}")
        doc_id = self.make_roll("roll-del-deny")
        self.assert_denied(service.delete_doc, self.wash, f"rolls/{doc_id}")

    def test_trim_delete_rules(self):
        for i, user in enumerate((self.trim, self.admin, self.ie)):
            doc_id = self.make_trim(f"order-del-ok-{i}")
            service.delete_doc(user, f"trims/{doc_id}")
        doc_id = self.make_trim("order-del-deny")
        self.assert_denied(service.delete_doc, self.planner, f"trims/{doc_id}")

    def test_cutplan_delete_rules(self):
        for i, user in enumerate((self.admin, self.ie, self.planner, self.merch)):
            doc_id = self.make_cutplan(f"MRN-del-ok-{i}")
            service.delete_doc(user, f"cutPlans/{doc_id}")
        doc_id = self.make_cutplan("MRN-del-deny")
        self.assert_denied(service.delete_doc, self.cutter, f"cutPlans/{doc_id}")

    def test_style_feedback_delete_rules(self):
        for i, user in enumerate((self.admin, self.ie, self.merch)):
            doc_id = self.make_feedback(f"order-del-ok-{i}")
            service.delete_doc(user, f"styleFeedbacks/{doc_id}")
        for i, user in enumerate((self.master, self.store)):
            doc_id = self.make_feedback(f"order-del-deny-{i}")
            self.assert_denied(service.delete_doc, user, f"styleFeedbacks/{doc_id}")

    def test_unknown_collection_default_denies_delete(self):
        self.assertFalse(A.can_delete(self.admin, "changeLogs", "1", {"x": 1}))
        self.assertFalse(A.can_delete(self.merch, "changeLogs", "1", None))


class UsersRuleTests(RulesTestCase):
    """
    ``users`` document rules: the anti-self-promotion create rule, the
    self-update whitelist and the ``mustChangePassword`` transition.
    """

    def test_pending_user_creates_own_profile(self):
        user = bare_user("signup@test.local")
        service.set_doc(
            user, f"users/{user.uid}", {"uid": user.uid, "email": user.email, "roles": ["PENDING"]}
        )
        doc = service.read_doc(user, f"users/{user.uid}")
        self.assertTrue(doc["exists"])
        self.assertEqual(doc["data"]["roles"], ["PENDING"])

    def test_create_profile_cannot_self_promote(self):
        user = bare_user("promote@test.local")
        for roles in (["ADMIN"], ["PENDING", "ADMIN"], ["STORE"], []):
            self.assert_denied(
                service.set_doc, user, f"users/{user.uid}", {"uid": user.uid, "roles": roles}
            )

    def test_create_profile_without_roles_is_denied(self):
        user = bare_user("noroles@test.local")
        self.assert_denied(service.set_doc, user, f"users/{user.uid}", {"uid": user.uid})

    def test_user_cannot_create_another_users_document(self):
        other = bare_user("other@test.local")
        self.assert_denied(
            service.set_doc, self.fresh, f"users/{other.uid}",
            {"uid": other.uid, "roles": ["PENDING"]},
        )

    def test_admin_creates_any_profile(self):
        service.set_doc(
            self.admin, "users/legacy-import", {"displayName": "Ghost", "roles": ["STORE"]}
        )
        doc = service.read_doc(self.admin, "users/legacy-import")
        self.assertTrue(doc["exists"])
        self.assertEqual(doc["data"]["roles"], ["STORE"])

    def test_user_updates_own_profile_fields(self):
        service.update_doc(self.merch, f"users/{self.merch.uid}", {"displayName": "New Name"})
        self.merch.refresh_from_db()
        self.assertEqual(self.merch.display_name, "New Name")

    def test_user_cannot_touch_roles_view_only_roles_or_preset(self):
        for patch in ({"roles": ["ADMIN"]}, {"viewOnlyRoles": ["ADMIN"]}, {"rolePreset": "IE"}):
            self.assert_denied(
                service.update_doc, self.merch, f"users/{self.merch.uid}", patch
            )

    def test_must_change_password_flips_true_to_false_only(self):
        # true -> false is allowed
        user = make_user("pw-true@test.local", ["STORE"], mustChangePassword=True)
        service.update_doc(user, f"users/{user.uid}", {"mustChangePassword": False})
        user.refresh_from_db()
        self.assertFalse(user.must_change_password)

        # false -> true is denied
        user2 = make_user("pw-false@test.local", ["STORE"], mustChangePassword=False)
        self.assert_denied(
            service.update_doc, user2, f"users/{user2.uid}", {"mustChangePassword": True}
        )
        # the key was never true in the old document
        user3 = make_user("pw-none@test.local", ["STORE"])
        self.assert_denied(
            service.update_doc, user3, f"users/{user3.uid}", {"mustChangePassword": True}
        )
        # deleting the key is not an explicit false
        self.assert_denied(
            service.update_doc, user, f"users/{user.uid}", {}, delete_keys=["mustChangePassword"]
        )

    def test_non_admin_cannot_update_another_profile(self):
        self.assert_denied(
            service.update_doc, self.merch, f"users/{self.admin.uid}", {"displayName": "Hax"}
        )
        self.assertFalse(
            A.can_update(self.merch, "users", self.admin.uid, {"roles": ["ADMIN"]}, {"displayName": "x"})
        )

    def test_admin_updates_and_deletes_any_profile(self):
        service.update_doc(self.admin, f"users/{self.merch.uid}", {"displayName": "Renamed"})
        self.merch.refresh_from_db()
        self.assertEqual(self.merch.display_name, "Renamed")
        service.delete_doc(self.admin, f"users/{self.merch.uid}")
        self.merch.refresh_from_db()
        self.assertFalse(self.merch.profile_created)

    def test_user_cannot_delete_own_profile(self):
        self.assert_denied(service.delete_doc, self.merch, f"users/{self.merch.uid}")


class AdminOwnerAccessTests(RulesTestCase):
    """ADMIN (and the migration-transition owner email) bypass every gate."""

    def test_owner_email_is_treated_as_admin(self):
        self.assertTrue(A.can_read(self.owner, "users", self.merch.uid, {"roles": ["MERCHANDISER"]}))
        self.assertTrue(
            A.can_create(self.owner, "orders", "order-x", {"styleCode": "S", "smv": 1})
        )
        self.assertTrue(
            A.can_update(self.owner, "orders", "order-1", {"smv": 1}, {"smv": 2})
        )
        self.assertTrue(A.can_delete(self.owner, "orders", "order-1", {}))
        service.set_doc(self.owner, "rolls/roll-owner", {"status": "NEW"})
        self.assertTrue(service.read_doc(self.owner, "rolls/roll-owner")["exists"])

    def test_admin_can_create_read_update_delete_every_collection(self):
        order_id = self.make_order("order-admin")
        roll_id = self.make_roll("roll-admin")
        trim_id = self.make_trim("order-admin")
        plan_id = self.make_cutplan("MRN-admin")
        feedback_id = self.make_feedback("order-admin")
        pm_id = self.make_pattern_master("pm-admin")
        notif_id = self.make_notification("notif-admin")
        docs = [
            (f"orders/{order_id}", {"status": "CLOSED"}),
            (f"rolls/{roll_id}", {"status": "ISSUED"}),
            (f"trims/{trim_id}", {"note": "x"}),
            (f"cutPlans/{plan_id}", {"status": "PLANNED"}),
            (f"styleFeedbacks/{feedback_id}", {"note": "x"}),
            (f"patternMasters/{pm_id}", {"active": False}),
            (f"notifications/{notif_id}", {"read": True}),
        ]
        for path, patch in docs:
            self.assertTrue(service.read_doc(self.admin, path)["exists"], path)
            service.update_doc(self.admin, path, patch)

        # subcollection path
        att_path = "orders/order-admin/attachments/att-admin2"
        service.set_doc(
            self.admin,
            att_path,
            {
                "associatedRequisitionId": "order-admin",
                "uploadedByUid": self.admin.uid,
                "fileSize": 10,
            },
        )
        self.assertTrue(service.read_doc(self.admin, att_path)["exists"])

        # profile path (create -> read -> update -> delete)
        profile_path = "users/legacy-profile"
        service.set_doc(
            self.admin, profile_path, {"displayName": "Ghost", "roles": ["PENDING"]}
        )
        self.assertTrue(service.read_doc(self.admin, profile_path)["exists"])
        service.update_doc(self.admin, profile_path, {"displayName": "Renamed"})
        service.delete_doc(self.admin, profile_path)
        self.assertFalse(service.read_doc(self.admin, profile_path)["exists"])

        for path, _patch in docs:
            service.delete_doc(self.admin, path)
            self.assertFalse(service.read_doc(self.admin, path)["exists"], path)
        service.delete_doc(self.admin, att_path)
        self.assertFalse(service.read_doc(self.admin, att_path)["exists"])
