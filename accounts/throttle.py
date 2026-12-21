"""
Throttling for sensitive auth endpoints.

* Failed-login lockout (legacy behavior: Firebase ``auth/too-many-requests``)
  — mirrors the legacy lockout message shown by the frontend after repeated
  failed attempts.
* Password-reset e-mail budget — ``/api/auth/send-reset-email`` is
  unauthenticated and sends real mail, so it is capped per target address
  (mail-bombing one inbox) and per client IP (harvesting / enumeration).

Both are backed by the Django cache so they work without extra tables; swap in
Redis in production for multi-process accuracy.
"""
from __future__ import annotations

from django.core.cache import cache

MAX_FAILED_ATTEMPTS = 10
WINDOW_SECONDS = 60 * 5  # 5-minute lockout window

# Password-reset e-mail budget.
RESET_MAX_PER_EMAIL = 3
RESET_EMAIL_WINDOW = 60 * 15  # 15 minutes
RESET_MAX_PER_IP = 10
RESET_IP_WINDOW = 60 * 60  # 1 hour


def _key(email: str) -> str:
    return f"login-fail:{email.lower()}"


def record_failed_login(email: str) -> bool:
    """
    Record a failed attempt. Returns True when the caller is now locked out
    (>= MAX failures inside the window).
    """
    key = _key(email)
    try:
        count = int(cache.get(key, 0)) + 1
    except (TypeError, ValueError):
        count = 1
    if count == 1:
        cache.set(key, count, WINDOW_SECONDS)
    else:
        cache.set(key, count, WINDOW_SECONDS)  # sliding window, matches UX
    return count >= MAX_FAILED_ATTEMPTS


def clear_failed_logins(email: str) -> None:
    cache.delete(_key(email))


def is_locked_out(email: str) -> bool:
    try:
        return int(cache.get(_key(email), 0)) >= MAX_FAILED_ATTEMPTS
    except (TypeError, ValueError):
        return False


def _bump(key: str, limit: int, window: int) -> bool:
    """Count one attempt; True while the caller is still within *limit*."""
    try:
        count = int(cache.get(key, 0)) + 1
    except (TypeError, ValueError):
        count = 1
    cache.set(key, count, window)  # sliding window, matches the login UX
    return count <= limit


def record_reset_request(email: str, ip: str) -> bool:
    """
    Count a password-reset e-mail request for *email* and *ip*.

    Returns True when the mail may be sent. Rejected attempts still consume
    budget, so hammering an address cannot be used to reset the counter.
    """
    email_ok = _bump(f"reset-mail:{email.strip().lower()}", RESET_MAX_PER_EMAIL, RESET_EMAIL_WINDOW)
    ip_ok = _bump(f"reset-mail-ip:{ip}", RESET_MAX_PER_IP, RESET_IP_WINDOW)
    return email_ok and ip_ok


def client_ip(request) -> str:
    """
    Best-effort client address: the first ``X-Forwarded-For`` entry when the
    request came through a proxy, else ``REMOTE_ADDR``.
    """
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if forwarded:
        return forwarded.split(",")[0].strip() or "unknown"
    return request.META.get("REMOTE_ADDR") or "unknown"
