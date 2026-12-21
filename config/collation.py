"""
Cross-database collation helper.

Firestore orders ISO-8601 strings byte-wise. PostgreSQL's default collation
does not (it ignores case/punctuation nuances), so date columns use the
``C`` collation there to preserve Firestore's ordering semantics.

SQLite has no ``C`` collation, but its default ``BINARY`` collation already
compares byte-wise — i.e. identical semantics — so ``None`` (no explicit
``COLLATE`` clause) is used on SQLite. This keeps ``DJANGO_TEST_DB=sqlite``
(and the Django test runner) usable without a PostgreSQL server.
"""
from __future__ import annotations

from django.db import connection

# ``connection.vendor`` is a class attribute on the database wrapper: reading
# it never opens a socket, so it is safe at model/migration import time.
C_COLLATION = "C" if connection.vendor == "postgresql" else None
