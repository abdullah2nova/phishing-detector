"""Password hashing (Argon2id via argon2-cffi) and the password policy.

Hashing
-------
* Argon2id with parameters from configuration; the encoded hash carries its
  own salt and parameters, so raising the cost later is safe:
  ``needs_rehash`` spots old hashes and they are upgraded at the next
  successful sign-in.
* Passwords are NFKC-normalized first, so the same password typed on two
  keyboards (composed vs. decomposed accents, full-width digits) verifies.
* ``burn`` spends the same effort as a real verification. Sign-in calls it
  when there is no hash to check, which keeps response times from revealing
  whether an email address has an account.

Policy
------
Length over complexity (NIST SP 800-63B): at least ``PASSWORD_MIN_LENGTH``
characters, no composition rules, a small block-list of passwords that are
long but still guessed first, and a few context checks. Passphrases are
welcome.
"""

from __future__ import annotations

import unicodedata

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MAX_PASSWORD_LENGTH = 256
MIN_DISTINCT_CHARACTERS = 5

# Long enough to pass a length rule, common enough to be tried first.
COMMON_PASSWORDS = frozenset({
    "123456789012", "1234567890123", "12345678901234", "123456789abc",
    "qwertyuiop12", "qwertyuiop123", "1q2w3e4r5t6y", "1qaz2wsx3edc",
    "password1234", "password12345", "password123!", "passw0rd1234",
    "iloveyou1234", "letmein12345", "welcome12345", "administrator",
    "changeme1234", "aaaaaaaaaaaa", "abcdefghijkl", "abc123abc123",
    "qwertyqwerty", "asdfghjklzxc", "zxcvbnm12345", "monkey123456",
    "football1234", "baseball1234", "superman1234", "trustno11234",
    "phishguard123", "phishingguard", "correcthorsebatterystaple",
})


class PasswordService:
    """Hash, verify and upgrade password hashes."""

    def __init__(self, *, time_cost: int, memory_cost_kib: int, parallelism: int) -> None:
        self._hasher = PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost_kib,
            parallelism=parallelism,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )
        # A real hash of a random value: verifying against it costs exactly
        # what a genuine check costs, and can never succeed.
        self._decoy_hash = self._hasher.hash(_normalize("decoy-" + __name__))

    def hash(self, password: str) -> str:
        return self._hasher.hash(_normalize(password))

    def verify(self, password_hash: str, password: str) -> bool:
        try:
            return self._hasher.verify(password_hash, _normalize(password))
        except VerifyMismatchError:
            return False
        except (VerificationError, InvalidHashError):
            # A corrupt or foreign hash is treated as a failed match, never as an error page.
            return False

    def needs_rehash(self, password_hash: str) -> bool:
        try:
            return self._hasher.check_needs_rehash(password_hash)
        except InvalidHashError:
            return True

    def burn(self, password: str) -> None:
        """Spend one verification's worth of work on a hash that cannot match."""
        self.verify(self._decoy_hash, password)


def _normalize(password: str) -> str:
    return unicodedata.normalize("NFKC", password)


def password_problem(password: object, *, min_length: int, email: str | None = None) -> str | None:
    """Return why ``password`` is not acceptable, or ``None`` when it is.

    The message is safe to show the person choosing the password.
    """
    if not isinstance(password, str):
        return "Password must be a string."
    normalized = _normalize(password)
    if len(normalized) < min_length:
        return f"Use at least {min_length} characters. A short phrase works well."
    if len(normalized) > MAX_PASSWORD_LENGTH:
        return f"Use at most {MAX_PASSWORD_LENGTH} characters."
    folded = normalized.casefold()
    if folded in COMMON_PASSWORDS:
        return "This password is too common. Choose something less predictable."
    if len(set(folded)) < MIN_DISTINCT_CHARACTERS:
        return "This password is too repetitive. Mix in more different characters."
    if email:
        local_part = email.split("@", 1)[0].casefold()
        if len(local_part) >= 4 and local_part in folded:
            return "Don't include your email address in your password."
    return None
