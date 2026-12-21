"""
Tests for the auth throttling helpers (``accounts/throttle.py``).

Two budgets share this module: the legacy failed-login lockout
(``auth/too-many-requests`` after ``MAX_FAILED_ATTEMPTS``) and the
password-reset e-mail budget (per address + per client IP). Both live in the
Django cache, so these tests also pin the behavior when a slot holds something
unparseable — with a shared Redis another process could write anything there,
and a corrupt value must restart the count rather than crash or lock out.
"""
from django.core.cache import cache
from django.test import RequestFactory, SimpleTestCase

from accounts.throttle import (
    MAX_FAILED_ATTEMPTS,
    RESET_MAX_PER_EMAIL,
    RESET_MAX_PER_IP,
    _bump,
    clear_failed_logins,
    client_ip,
    is_locked_out,
    record_failed_login,
    record_reset_request,
)


class CacheIsolationMixin:
    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()


class FailedLoginLockoutTests(CacheIsolationMixin, SimpleTestCase):
    def test_lockout_lands_exactly_on_the_max_attempt(self):
        for attempt in range(1, MAX_FAILED_ATTEMPTS):
            self.assertFalse(
                record_failed_login("lock@example.com"), f"attempt {attempt} still allowed"
            )
            self.assertFalse(is_locked_out("lock@example.com"))
        self.assertTrue(record_failed_login("lock@example.com"))
        self.assertTrue(is_locked_out("lock@example.com"))

    def test_clear_failed_logins_unlocks_the_address(self):
        for _ in range(MAX_FAILED_ATTEMPTS):
            record_failed_login("clear@example.com")
        self.assertTrue(is_locked_out("clear@example.com"))

        clear_failed_logins("clear@example.com")
        self.assertFalse(is_locked_out("clear@example.com"))

    def test_lockout_is_scoped_per_address_and_case_insensitive(self):
        for _ in range(MAX_FAILED_ATTEMPTS):
            record_failed_login("Mixed@Example.COM")
        self.assertTrue(is_locked_out("mixed@example.com"))
        self.assertFalse(is_locked_out("other@example.com"))

    def test_unparseable_cache_value_restarts_the_count(self):
        cache.set("login-fail:corrupt@example.com", "not-a-number")
        self.assertFalse(is_locked_out("corrupt@example.com"))
        self.assertFalse(record_failed_login("corrupt@example.com"))
        self.assertEqual(cache.get("login-fail:corrupt@example.com"), 1)

    def test_unparseable_value_never_locks_out_on_read(self):
        cache.set("login-fail:list@example.com", ["also", "not", "a", "number"])
        self.assertFalse(is_locked_out("list@example.com"))


class ResetBudgetHelperTests(CacheIsolationMixin, SimpleTestCase):
    def test_bump_allows_exactly_the_limit_then_rejects(self):
        key = "reset-mail:bump@example.com"
        for attempt in range(1, RESET_MAX_PER_EMAIL + 1):
            self.assertTrue(_bump(key, RESET_MAX_PER_EMAIL, 60), f"attempt {attempt}")
        self.assertFalse(_bump(key, RESET_MAX_PER_EMAIL, 60))

    def test_bump_restarts_on_an_unparseable_cache_value(self):
        key = "reset-mail:corrupt@example.com"
        cache.set(key, "garbage")
        self.assertTrue(_bump(key, RESET_MAX_PER_EMAIL, 60))
        self.assertEqual(cache.get(key), 1)

    def test_reset_request_spends_both_budgets(self):
        for i in range(RESET_MAX_PER_IP):
            self.assertTrue(record_reset_request(f"probe-{i}@example.com", "198.51.100.9"))
        # The per-IP budget is exhausted: a fresh address is refused too.
        self.assertFalse(record_reset_request("fresh@example.com", "198.51.100.9"))
        # ... but a different client keeps its own budget.
        self.assertTrue(record_reset_request("fresh@example.com", "203.0.113.5"))

    def test_reset_budget_is_scoped_per_target_address(self):
        for _ in range(RESET_MAX_PER_EMAIL):
            self.assertTrue(record_reset_request("busy@example.com", "198.51.100.1"))
        self.assertFalse(record_reset_request("busy@example.com", "198.51.100.1"))
        self.assertTrue(record_reset_request("calm@example.com", "198.51.100.1"))


class ClientIpTests(SimpleTestCase):
    def setUp(self):
        self.factory = RequestFactory()

    def test_first_forwarded_entry_wins(self):
        request = self.factory.get("/", HTTP_X_FORWARDED_FOR="203.0.113.7, 10.0.0.1")
        self.assertEqual(client_ip(request), "203.0.113.7")

    def test_forwarded_entry_is_stripped(self):
        request = self.factory.get("/", HTTP_X_FORWARDED_FOR="  203.0.113.8  ")
        self.assertEqual(client_ip(request), "203.0.113.8")

    def test_whitespace_only_forwarded_falls_back_to_unknown(self):
        request = self.factory.get("/", HTTP_X_FORWARDED_FOR="   ")
        self.assertEqual(client_ip(request), "unknown")

    def test_remote_addr_when_the_request_is_direct(self):
        request = self.factory.get("/", REMOTE_ADDR="127.0.0.1")
        self.assertEqual(client_ip(request), "127.0.0.1")

    def test_empty_remote_addr_is_unknown(self):
        request = self.factory.get("/", REMOTE_ADDR="")
        self.assertEqual(client_ip(request), "unknown")
