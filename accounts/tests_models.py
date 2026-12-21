"""
Tests for the ``accounts.User`` model itself: profile-document derivation,
the manager's validation guards and the ``data`` write path.

``User.save()`` always re-derives the profile columns (roles, display name,
``profile_created``, …) from ``data`` — the Firestore document is the single
source of truth — so these tests pin that a raw column assignment never
survives a write and that ``apply_fs_document`` keeps byte-fidelity with the
legacy ``users/{uid}`` document, including key deletion.
"""
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase

from dataapi.documents import DELETE_FIELD

User = get_user_model()


class UserManagerTests(TestCase):
    def test_create_user_without_an_email_is_rejected(self):
        with self.assertRaises(ValueError):
            User.objects.create_user("", password="secret123")

    def test_create_superuser_carries_the_staff_flags(self):
        root = User.objects.create_superuser("root@example.com", "secret123")
        self.assertTrue(root.is_staff)
        self.assertTrue(root.is_superuser)
        self.assertFalse(root.profile_created)

    def test_explicit_uid_is_honored_for_legacy_imports(self):
        user = User.objects.create_user(
            "legacy@example.com", password="secret123", uid="legacy-firebase-uid"
        )
        self.assertEqual(user.pk, "legacy-firebase-uid")


class UserProfileDocumentTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(email="worker@example.com", password="pw12345")

    def test_has_profile_reflects_the_document(self):
        self.assertFalse(self.user.has_profile)
        self.assertEqual(self.user.to_fs_dict(), {})

        self.user.apply_fs_document({"displayName": "Worker"})
        self.assertTrue(self.user.has_profile)
        self.assertEqual(self.user.to_fs_dict(), {"displayName": "Worker"})

    def test_save_rederives_columns_instead_of_trusting_them(self):
        # A bare column assignment must not survive the write: data wins.
        self.user.roles = ["ADMIN"]
        self.user.display_name = "Pretend"
        self.user.save()
        self.user.refresh_from_db()
        self.assertIsNone(self.user.roles)
        self.assertEqual(self.user.display_name, "")

        # ... and a document write re-derives them on the same path.
        self.user.apply_fs_document({"displayName": "Worker", "roles": ["CUTTER"]})
        self.user.save()
        self.user.refresh_from_db()
        self.assertEqual(self.user.roles, ["CUTTER"])
        self.assertEqual(self.user.display_name, "Worker")
        self.assertTrue(self.user.profile_created)

    def test_none_data_is_normalized_to_an_empty_document(self):
        raw = User(email="raw@example.com", password="unused", data=None)
        raw.save()
        raw.refresh_from_db()
        self.assertEqual(raw.data, {})
        self.assertFalse(raw.profile_created)

    def test_partial_patch_merges_and_deletes_keys(self):
        self.user.apply_fs_document(
            {"displayName": "Worker", "roles": ["CUTTER"], "note": "keep me"}
        )
        self.user.apply_fs_document(
            {"roles": DELETE_FIELD, "displayName": "Renamed"}, partial=True
        )
        self.user.save()
        self.user.refresh_from_db()

        self.assertEqual(self.user.data, {"displayName": "Renamed", "note": "keep me"})
        self.assertIsNone(self.user.roles, "deleted key derives back to None")
        self.assertEqual(self.user.display_name, "Renamed")

    def test_full_replace_drops_absent_keys(self):
        self.user.apply_fs_document({"displayName": "Worker", "roles": ["CUTTER"]})
        self.user.apply_fs_document({"displayName": "Worker"})  # no merge flag
        self.user.save()
        self.user.refresh_from_db()

        self.assertEqual(self.user.data, {"displayName": "Worker"})
        self.assertIsNone(self.user.roles)


class UserRuleAttributeTests(SimpleTestCase):
    def test_rule_helpers_read_the_derived_columns(self):
        from accounts.rules import is_admin, is_approved_user

        user = User(
            uid="u1",
            email="someone@example.com",
            roles=["ADMIN"],
            view_only_roles=[],
            profile_created=True,
            data={"roles": ["ADMIN"]},
        )
        self.assertTrue(is_admin(user))
        self.assertTrue(is_approved_user(user))

        user.data = {"roles": ["PENDING"]}
        user.roles = ["PENDING"]
        self.assertFalse(is_approved_user(user))
