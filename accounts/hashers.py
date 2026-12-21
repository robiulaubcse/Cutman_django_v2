"""
Verification of legacy Firebase Identity-Toolkit password hashes.

Firebase stores password hashes in the format::

    scrypt$<N>$<r>$<p>$<base64 salt>$<base64 hash>

which is structurally identical to Django's own ``scrypt`` encoding but not
byte-compatible (different key lengths and base64 flavors), so Django's
built-in ``ScryptPasswordHasher`` rejects every migrated hash. This class
claims the ``scrypt`` algorithm name *before* the built-in one (see
``PASSWORD_HASHERS`` in ``config/settings.py``) and verifies the Firebase
variant:

* ``N``, ``r``, ``p`` are read from the stored hash itself (Google's
  Identity-Toolkit defaults are N=16384, r=8, p=1);
* the derived-key length and base64 flavor are not recorded in the format,
  so both documented candidates are tried (64/32 bytes, standard/url-safe,
  padded/unpadded). A password only ever matches on an exact byte
  comparison of the derived key against the stored hash, so guessing a
  wrong candidate can never accept a wrong password;
* anything that does not verify falls through to Django's built-in scrypt
  verifier (Django-native hashes keep working) and finally fails closed.

New passwords are never encoded with this hasher: PBKDF2 is listed first in
``PASSWORD_HASHERS``, so ``make_password()`` always picks it.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

from django.contrib.auth.hashers import BasePasswordHasher, ScryptPasswordHasher

# Candidate derived-key lengths: Firebase exports do not record which one was
# used, and the two documented variants exist in the wild. Trying both is
# safe because each candidate is compared against the stored hash bytes.
_DKLEN_CANDIDATES = (64, 32)


def _b64decode(value: str) -> bytes | None:
    """Decode base64 in any flavor Firebase may have used (None on failure)."""
    if not value:
        return None
    padded = value + "=" * (-len(value) % 4)
    for candidate in (value, padded):
        for decoder in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                decoded = decoder(candidate)
            except (binascii.Error, ValueError):
                continue
            if decoded:
                return decoded
    return None


class FirebaseScryptPasswordHasher(BasePasswordHasher):
    """Verify Firebase ``scrypt$N$r$p$salt$hash`` password hashes."""

    # Must match the prefix Firebase writes; ``identify_hasher()`` picks the
    # first hasher in PASSWORD_HASHERS with this algorithm name, which is why
    # this class is listed before django.contrib.auth.hashers.ScryptPasswordHasher.
    algorithm = "scrypt"

    def encode(self, password: str, salt: str, iterations: int | None = None) -> str:
        # Never used for new passwords (PBKDF2 is first in PASSWORD_HASHERS);
        # delegating keeps the produced format valid if configuration changes.
        return ScryptPasswordHasher().encode(password, salt)

    def verify(self, password: str, encoded: str) -> bool:
        if not isinstance(encoded, str) or not isinstance(password, str):
            return False
        parts = encoded.split("$", 5)
        if len(parts) == 6 and parts[0] == "scrypt" and self._verify_firebase(password, parts):
            return True
        # Not a Firebase hash (or no match): try Django's own scrypt encoding,
        # then fail closed.
        try:
            return ScryptPasswordHasher().verify(password, encoded)
        except (ValueError, TypeError):
            return False

    @classmethod
    def _verify_firebase(cls, password: str, parts: list[str]) -> bool:
        _, n, r, p, salt_b64, hash_b64 = parts
        try:
            param_n, param_r, param_p = int(n), int(r), int(p)
        except ValueError:
            return False
        # Refuse absurd parameters up front: a crafted value in the database
        # must never turn a login attempt into a memory bomb. Google's
        # parameters (16384/8/1) sit far below these bounds.
        if not (1 < param_n <= 2**20 and 1 <= param_r <= 64 and 1 <= param_p <= 32):
            return False

        salt = _b64decode(salt_b64)
        target = _b64decode(hash_b64)
        if salt is None or target is None:
            return False

        material = password.encode("utf-8")
        # OpenSSL needs ~128*N*r bytes; give it headroom over its 32 MB default.
        maxmem = max(32 * 1024 * 1024, 256 * param_n * param_r)
        for dklen in _DKLEN_CANDIDATES:
            try:
                derived = hashlib.scrypt(
                    material,
                    salt=salt,
                    n=param_n,
                    r=param_r,
                    p=param_p,
                    dklen=dklen,
                    maxmem=maxmem,
                )
            except (ValueError, TypeError):
                return False
            if hmac.compare_digest(derived, target):
                return True
        return False
