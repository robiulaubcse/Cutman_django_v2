"""
Tests for the server-side rule helpers (``accounts.rules``).

``accounts/rules.py`` is the port of ``firestore.rules`` helpers used by the
authorization layer; these are pure functions, so they are exercised directly
with stand-in user objects (no database, no HTTP).
"""
from types import SimpleNamespace

from django.test import SimpleTestCase

from accounts.rules import (
    APPROVED_ROLES,
    DEPARTMENT_ROLES,
    OWNER_EMAIL,
    MISSING,
    _view_only_roles,
    affected_keys,
    diff_affected_keys,
    has_admin_claim,
    has_any,
    has_any_role,
    has_only,
    has_role,
    is_admin,
    is_approved_user,
    is_ie_user,
    is_pattern_master,
    is_signed_in,
    user_doc_exists,
)


def user(**kwargs) -> SimpleNamespace:
    """Build a user shaped like ``accounts.models.User`` for rule checks."""
    defaults = {
        "uid": "uid-1",
        "email": "someone@example.com",
        "roles": None,
        "view_only_roles": None,
        "role_preset": None,
        "profile_created": True,
        "data": {},
    }
    defaults.update(kwargs)
    return SimpleNamespace(**defaults)


class SignInAndRoleTests(SimpleTestCase):
    def test_is_signed_in(self):
        self.assertFalse(is_signed_in(None))
        self.assertTrue(is_signed_in(user()))

    def test_is_admin_by_role_or_owner_email(self):
        self.assertFalse(is_admin(None))
        self.assertTrue(is_admin(user(roles=["ADMIN"])))
        self.assertTrue(is_admin(user(roles=["CUTTER", "ADMIN"])))
        self.assertFalse(is_admin(user(roles=["CUTTER"])))
        # Migration-transition owner access is case-insensitive on the e-mail.
        self.assertTrue(is_admin(user(email=OWNER_EMAIL.upper(), roles=[])))
        self.assertFalse(is_admin(user(email="other@example.com", roles=[])))

    def test_has_role_requires_a_profile_document(self):
        self.assertFalse(has_role(None, "CUTTER"))
        self.assertTrue(has_role(user(roles=["CUTTER"]), "CUTTER"))
        self.assertFalse(has_role(user(roles=["CUTTER"]), "STORE"))
        # Roles without a users/{uid} document are not trusted (rules:
        # getUserData() on a missing document fails the whole expression).
        self.assertFalse(
            has_role(user(roles=["CUTTER"], profile_created=False), "CUTTER")
        )

    def test_has_role_admin_bypasses_the_profile_check(self):
        self.assertTrue(
            has_role(user(roles=["ADMIN"], profile_created=False), "STORE")
        )

    def test_has_any_role(self):
        self.assertFalse(has_any_role(None, ["STORE"]))
        self.assertTrue(has_any_role(user(roles=["WASH"]), ["STORE", "WASH"]))
        self.assertFalse(has_any_role(user(roles=["WASH"]), ["STORE"]))
        self.assertFalse(
            has_any_role(user(roles=["WASH"], profile_created=False), ["WASH"])
        )
        self.assertTrue(has_any_role(user(roles=["ADMIN"]), ["STORE"]))


class PresetTests(SimpleTestCase):
    def test_is_pattern_master(self):
        self.assertFalse(is_pattern_master(None))
        self.assertTrue(is_pattern_master(user(role_preset="P_MASTER")))
        self.assertFalse(is_pattern_master(user(role_preset="IE")))
        self.assertFalse(is_pattern_master(user(role_preset=None)))
        self.assertFalse(
            is_pattern_master(user(role_preset="P_MASTER", profile_created=False))
        )
        # Admins are never pattern masters (the rules check !isAdmin() first).
        self.assertFalse(
            is_pattern_master(user(role_preset="P_MASTER", roles=["ADMIN"]))
        )

    def test_is_ie_user_by_preset(self):
        self.assertFalse(is_ie_user(None))
        self.assertTrue(is_ie_user(user(role_preset="IE")))
        # Any other explicit preset excludes the user, even with every role.
        self.assertFalse(
            is_ie_user(user(role_preset="STORE", roles=list(DEPARTMENT_ROLES)))
        )

    def test_is_ie_user_by_holding_every_department_role(self):
        self.assertTrue(is_ie_user(user(roles=list(DEPARTMENT_ROLES))))
        self.assertFalse(
            is_ie_user(user(roles=[r for r in DEPARTMENT_ROLES if r != "WASH"]))
        )
        self.assertFalse(is_ie_user(user(roles=[])))
        self.assertFalse(is_ie_user(user(profile_created=False)))

    def test_is_ie_user_admin_bypass(self):
        self.assertTrue(is_ie_user(user(roles=["ADMIN"])))


class ApprovedUserTests(SimpleTestCase):
    def test_admin_is_always_approved(self):
        self.assertTrue(is_approved_user(user(roles=["ADMIN"])))
        self.assertFalse(is_approved_user(None))

    def test_missing_profile_is_not_approved(self):
        self.assertFalse(is_approved_user(user(profile_created=False)))

    def test_profile_without_a_roles_key_is_not_approved(self):
        # Mirrors the unguarded getUserData().roles.hasAny([...]) in the rules
        # file: a missing key is a rules evaluation error -> deny.
        self.assertFalse(is_approved_user(user(data={"displayName": "X"})))

    def test_pending_user_is_not_approved(self):
        self.assertFalse(is_approved_user(user(roles=["PENDING"], data={"roles": ["PENDING"]})))
        # PENDING wins even when a department role is present too.
        self.assertFalse(
            is_approved_user(
                user(roles=["CUTTER", "PENDING"], data={"roles": ["CUTTER", "PENDING"]})
            )
        )

    def test_department_role_approves(self):
        for role in APPROVED_ROLES[:3]:
            with self.subTest(role=role):
                self.assertTrue(
                    is_approved_user(user(roles=[role], data={"roles": [role]}))
                )

    def test_view_only_department_role_approves(self):
        self.assertTrue(
            is_approved_user(
                user(
                    roles=[],
                    view_only_roles=["MERCHANDISER"],
                    data={"roles": [], "viewOnlyRoles": ["MERCHANDISER"]},
                )
            )
        )

    def test_only_non_department_roles_are_not_approved(self):
        self.assertFalse(
            is_approved_user(
                user(roles=["PENDING"], data={"roles": ["SOMETHING_ELSE"]})
            )
        )
        self.assertFalse(
            is_approved_user(
                user(
                    roles=[],
                    view_only_roles=["NOT_A_DEPARTMENT"],
                    data={"roles": [], "viewOnlyRoles": ["NOT_A_DEPARTMENT"]},
                )
            )
        )

    def test_has_admin_claim_matches_is_admin(self):
        self.assertTrue(has_admin_claim(user(roles=["ADMIN"])))
        self.assertFalse(has_admin_claim(user(roles=["CUTTER"])))

    def test_user_doc_exists(self):
        self.assertFalse(user_doc_exists(None))
        self.assertFalse(user_doc_exists(user(profile_created=False)))
        self.assertTrue(user_doc_exists(user()))


class DiffHelperTests(SimpleTestCase):
    def test_affected_keys_reports_additions_removals_and_changes(self):
        old = {"a": 1, "b": 2, "c": 3}
        new = {"a": 1, "b": 9, "d": 4}
        self.assertEqual(affected_keys(old, new), {"b", "c", "d"})

    def test_explicit_null_differs_from_an_absent_key(self):
        self.assertEqual(affected_keys({"a": 1}, {"a": None}), {"a"})
        self.assertEqual(affected_keys({"a": None}, {"a": 1}), {"a"})
        self.assertEqual(affected_keys({"a": None}, {}), {"a"})

    def test_equal_values_and_double_absence_are_unaffected(self):
        self.assertEqual(affected_keys({"a": 1}, {"a": 1}), set())
        self.assertEqual(affected_keys({}, {}), set())
        # Same object identity short-circuits (list/dict equality is by value).
        shared = ["x"]
        self.assertEqual(affected_keys({"a": shared}, {"a": shared}), set())

    def test_equal_but_distinct_values_are_unaffected(self):
        # Equal by value but not identical objects: the `is` short-circuit
        # misses and the `==` comparison decides.
        self.assertEqual(affected_keys({"a": [1, 2]}, {"a": [1, 2]}), set())
        self.assertEqual(affected_keys({"a": {"b": 1}}, {"a": {"b": 1}}), set())
        self.assertEqual(affected_keys({"a": "x" + "y"}, {"a": "xy"}), set())

    def test_diff_affected_keys_against_a_missing_document(self):
        # Create: every key of the incoming document is affected.
        self.assertEqual(diff_affected_keys(None, {"a": 1, "b": 2}), {"a", "b"})
        self.assertEqual(diff_affected_keys(None, None), set())
        self.assertEqual(diff_affected_keys({"a": 1}, {"a": 2}), {"a"})

    def test_missing_sentinel_is_exported(self):
        # The sentinel distinguishes "absent" from "present with null".
        self.assertEqual(repr(MISSING), "<MISSING>")

    def test_has_only_and_has_any(self):
        self.assertTrue(has_only({"a"}, {"a", "b"}))
        self.assertFalse(has_only({"a", "c"}, {"a", "b"}))
        self.assertTrue(has_only(set(), {"a"}))
        self.assertTrue(has_any({"a", "c"}, {"c"}))
        self.assertFalse(has_any({"a"}, {"b"}))


class ViewOnlyRolesHelperTests(SimpleTestCase):
    def test_reads_the_view_only_roles_column(self):
        self.assertEqual(_view_only_roles(user(view_only_roles=["STORE"])), ["STORE"])
        self.assertEqual(_view_only_roles(user(view_only_roles=None)), [])
        self.assertEqual(_view_only_roles(user()), [])
        self.assertEqual(_view_only_roles(None), [])
